//! 变异 fuzz：对合法样本（TLS ClientHello / HTTP 请求 / DNS 应答 / 真实 QUIC Initial）
//! 做随机变异后喂给解析器，确认 release（panic=abort）下不会因畸形输入整机退出。
use crashcore::dns::wire::{self, ParsedResponse};
use crashcore::quic_sniff::QuicSniffer;
use crashcore::sniff::{self, Sniffer};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 11
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn tls_hello(sni: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0u8; 32]);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);
    let mut name_entry = vec![0x00];
    name_entry.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    name_entry.extend_from_slice(sni.as_bytes());
    let mut list = Vec::new();
    list.extend_from_slice(&(name_entry.len() as u16).to_be_bytes());
    list.extend_from_slice(&name_entry);
    let mut extensions = vec![0x00, 0x00];
    extensions.extend_from_slice(&(list.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&list);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);
    let mut handshake = vec![0x01];
    let n = body.len();
    handshake.extend_from_slice(&[
        ((n >> 16) & 0xFF) as u8,
        ((n >> 8) & 0xFF) as u8,
        (n & 0xFF) as u8,
    ]);
    handshake.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

fn dns_response() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[0x12, 0x34, 0x81, 0x80]); // id, flags
    out.extend_from_slice(&[0x00, 0x01, 0x00, 0x02, 0x00, 0x01, 0x00, 0x01]);
    // question: www.example.com A IN
    for label in ["www", "example", "com"] {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    // answer 1: C00C A 300 4B
    out.extend_from_slice(&[
        0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C, 0x00, 0x04, 1, 2, 3, 4,
    ]);
    // authority: SOA with a compressed name and mname
    out.extend_from_slice(&[
        0xC0, 0x10, 0x00, 0x06, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x1F,
    ]);
    out.extend_from_slice(&[0xC0, 0x10]); // mname
    out.extend_from_slice(&[0xC0, 0x10]); // rname
    out.extend_from_slice(&[0u8; 20]);
    // additional: OPT
    out.extend_from_slice(&[
        0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    out
}

fn mutate(rng: &mut Rng, base: &[u8]) -> Vec<u8> {
    let mut data = base.to_vec();
    let ops = 1 + rng.below(6);
    for _ in 0..ops {
        match rng.below(4) {
            0 if !data.is_empty() => {
                let i = rng.below(data.len());
                data[i] ^= 1 << rng.below(8);
            }
            1 if !data.is_empty() => {
                let i = rng.below(data.len());
                let cut = 1 + rng.below(data.len() - i);
                data.drain(i..i + cut);
            }
            2 if data.len() < 2048 => {
                let i = rng.below(data.len() + 1);
                let n = 1 + rng.below(16);
                let j = rng.below(base.len());
                let mut insert = Vec::new();
                for k in 0..n {
                    insert.push(base[(j + k) % base.len()]);
                }
                data.splice(i..i, insert);
            }
            _ if !data.is_empty() => {
                let i = rng.below(data.len());
                data[i] = rng.next() as u8;
            }
            _ => {}
        }
    }
    data
}

#[test]
fn mutated_valid_samples_do_not_panic() {
    let tls = tls_hello("sniffed.example.com");
    let http =
        b"GET /index HTTP/1.1\r\nHost: sniffed-http.example.com:8080\r\nUser-Agent: x\r\n\r\n"
            .to_vec();
    let dns = dns_response();
    let mut quic: Vec<Vec<u8>> = Vec::new();
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/quic");
    let dir = dir.as_path();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        let hex: String = text.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        let bytes: Vec<u8> = (0..hex.len() / 2)
            .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
            .collect();
        quic.push(bytes);
    }

    let sniffers = [Sniffer::Tls, Sniffer::Http, Sniffer::Quic];
    let mut rng = Rng(0xDEAD_BEEF_1234_5678);
    for round in 0..20_000 {
        let sample: &[u8] = match round % 4 {
            0 => &tls,
            1 => &http,
            2 => &dns,
            _ => &quic[round % quic.len()],
        };
        let data = mutate(&mut rng, sample);
        let _ = sniff::detect(&data, &sniffers);
        let _ = wire::parse_query(&data);
        let _ = wire::extract_addresses(&data);
        let mut response = data.clone();
        if let Ok(parsed) = ParsedResponse::new(&mut response) {
            let _ = parsed.addresses();
        }
        let mut sniffer = QuicSniffer::new();
        let _ = sniffer.feed(&data);
        // 多包累积状态
        if let Some(next) = quic.get(round % quic.len()) {
            let _ = sniffer.feed(next);
        }
    }
}
