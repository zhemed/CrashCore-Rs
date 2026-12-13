//! Linux 网络底层：TProxy 套接字、原始目的地址、SO_MARK、透明写回。
//!
//! 处理 tproxy 的关键点：
//! 1. TCP：监听 socket 设 `IP_TRANSPARENT`，`accept()` 之后 `local_addr()` 就是原始目的地址；
//! 2. UDP：监听 socket 设 `IP_TRANSPARENT` + `IP_RECVORIGDSTADDR`，用 `recvmsg()` 的
//!    control message 取原始目的地址；
//! 3. 写回：UDP 回包要用一个绑定到原始目的地址的透明 socket 发给客户端，
//!    否则客户端看到源地址不对会丢弃；
//! 4. 出站 socket 设 `SO_MARK`（route.default_mark），避免被策略路由送回本机造成环路。

use std::io;
use std::mem;
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket as StdUdpSocket,
};
use std::os::fd::{AsRawFd, RawFd};

use anyhow::{Context, Result};
use tokio::io::unix::AsyncFd;

/// `IP_TRANSPARENT`（Linux）。
pub const IP_TRANSPARENT: libc::c_int = 19;
/// `IP_RECVORIGDSTADDR`（Linux）。
pub const IP_RECVORIGDSTADDR: libc::c_int = 20;
/// `IPV6_TRANSPARENT`（Linux）。
pub const IPV6_TRANSPARENT: libc::c_int = 75;
/// `IPV6_RECVORIGDSTADDR`（Linux）。
pub const IPV6_RECVORIGDSTADDR: libc::c_int = 74;

fn setsockopt_int(
    fd: RawFd,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    let ret = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            &value as *const libc::c_int as *const libc::c_void,
            mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// 设置 `SO_MARK`（0 表示不动）。
pub fn set_mark(fd: RawFd, mark: u32) -> io::Result<()> {
    if mark == 0 {
        return Ok(());
    }
    setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_MARK, mark as libc::c_int)
}

/// 尽量把 socket 缓冲放大：先试 `SO_*BUFFORCE`（root 可绕过 sysctl 上限），
/// 失败再退回普通 `SO_*BUF`（受 `net.core.*mem_max` 限制）。失败不影响功能。
fn enlarge_socket_buffers(fd: RawFd, recv_bytes: libc::c_int, send_bytes: libc::c_int) {
    set_sockopt_int_force(fd, libc::SO_RCVBUFFORCE, libc::SO_RCVBUF, recv_bytes);
    set_sockopt_int_force(fd, libc::SO_SNDBUFFORCE, libc::SO_SNDBUF, send_bytes);
}

fn set_sockopt_int_force(
    fd: RawFd,
    force_opt: libc::c_int,
    normal_opt: libc::c_int,
    bytes: libc::c_int,
) {
    for opt in [force_opt, normal_opt] {
        let value = bytes;
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                opt,
                &value as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            return;
        }
    }
}

fn new_socket(addr: SocketAddr, kind: libc::c_int) -> io::Result<socket2::Socket> {
    let domain = if addr.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    let socket = socket2::Socket::new(
        socket2::Domain::from(domain),
        socket2::Type::from(kind),
        None,
    )?;
    Ok(socket)
}

fn set_transparent(fd: RawFd, addr: SocketAddr) -> io::Result<()> {
    if addr.is_ipv4() {
        setsockopt_int(fd, libc::SOL_IP, IP_TRANSPARENT, 1)
    } else {
        setsockopt_int(fd, libc::SOL_IPV6, IPV6_TRANSPARENT, 1)
    }
}

fn set_recv_orig_dst(fd: RawFd, addr: SocketAddr) -> io::Result<()> {
    if addr.is_ipv4() {
        setsockopt_int(fd, libc::SOL_IP, IP_RECVORIGDSTADDR, 1)
    } else {
        setsockopt_int(fd, libc::SOL_IPV6, IPV6_RECVORIGDSTADDR, 1)
    }
}

/// 创建 TCP 监听 socket（可选 `IP_TRANSPARENT`，用于 tproxy）。
///
/// `SO_REUSEADDR` 总是开启：tproxy 重启/多实例时避免 `Address already in use`。
pub fn create_tcp_listener(addr: SocketAddr, transparent: bool) -> Result<std::net::TcpListener> {
    let socket = new_socket(addr, libc::SOCK_STREAM)?;
    socket.set_reuse_address(true)?;
    if transparent {
        set_transparent(socket.as_raw_fd(), addr)
            .with_context(|| format!("set IP_TRANSPARENT on tcp {addr}"))?;
    }
    socket
        .bind(&addr.into())
        .with_context(|| format!("bind tcp {addr}"))?;
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

/// 创建 UDP socket（可选 `IP_TRANSPARENT` / `IP_RECVORIGDSTADDR`）。
pub fn create_udp_socket(
    addr: SocketAddr,
    transparent: bool,
    recv_orig_dst: bool,
) -> Result<StdUdpSocket> {
    let socket = new_socket(addr, libc::SOCK_DGRAM)?;
    socket.set_reuse_address(true)?;
    if transparent {
        set_transparent(socket.as_raw_fd(), addr)
            .with_context(|| format!("set IP_TRANSPARENT on udp {addr}"))?;
    }
    if recv_orig_dst {
        set_recv_orig_dst(socket.as_raw_fd(), addr)
            .with_context(|| format!("set IP_RECVORIGDSTADDR on udp {addr}"))?;
    }
    socket
        .bind(&addr.into())
        .with_context(|| format!("bind udp {addr}"))?;
    enlarge_socket_buffers(socket.as_raw_fd(), 1024 * 1024, 512 * 1024);
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

/// 绑定到任意地址的透明 UDP socket（tproxy 回包写回用）。
pub fn create_udp_writeback(bind: SocketAddr) -> Result<StdUdpSocket> {
    let socket = new_socket(bind, libc::SOCK_DGRAM)?;
    socket.set_reuse_address(true)?;
    set_transparent(socket.as_raw_fd(), bind)
        .with_context(|| format!("set IP_TRANSPARENT on writeback {bind}"))?;
    socket
        .bind(&bind.into())
        .with_context(|| format!("bind writeback {bind}"))?;
    set_sockopt_int_force(
        socket.as_raw_fd(),
        libc::SO_SNDBUFFORCE,
        libc::SO_SNDBUF,
        512 * 1024,
    );
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

/// 绑定一个未连接的 UDP socket（QUIC 客户端用），设置 `SO_MARK`。
pub fn create_udp_client_socket(mark: u32) -> Result<StdUdpSocket> {
    let address: SocketAddr = "0.0.0.0:0"
        .parse()
        .expect("hard-coded socket address is valid");
    let socket = new_socket(address, libc::SOCK_DGRAM)?;
    set_mark(socket.as_raw_fd(), mark).context("set SO_MARK on quic socket")?;
    // 100Mbps × 190ms 的 BDP 约 2.4MB，默认 224KB 只有零头，突发时会丢包重传。
    enlarge_socket_buffers(socket.as_raw_fd(), 2 * 1024 * 1024, 1024 * 1024);
    socket
        .bind(&address.into())
        .context("bind quic client socket")?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

/// 异步 TCP 出站连接（设置 `SO_MARK`，并关闭 Nagle 以降低小包延迟）。
pub async fn dial_tcp(addr: SocketAddr, mark: u32) -> Result<tokio::net::TcpStream> {
    let socket = if addr.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    set_mark(socket.as_raw_fd(), mark).context("set SO_MARK on tcp outbound")?;
    let stream = socket
        .connect(addr)
        .await
        .with_context(|| format!("connect tcp {addr}"))?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// 双向转发的缓冲大小（tokio 默认 8KiB，大流量下 syscall/唤醒偏多）。
const RELAY_BUF_SIZE: usize = 16 * 1024;

/// 双向转发：用更大缓冲降低大流量下的系统调用与调度开销。
pub async fn relay<A, B>(a: &mut A, b: &mut B) -> std::io::Result<(u64, u64)>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    tokio::io::copy_bidirectional_with_sizes(a, b, RELAY_BUF_SIZE, RELAY_BUF_SIZE).await
}

/// 异步 UDP 出站 socket（connect 到目标，设置 `SO_MARK`）。
pub async fn dial_udp(addr: SocketAddr, mark: u32) -> Result<tokio::net::UdpSocket> {
    let socket = new_socket(addr, libc::SOCK_DGRAM)?;
    set_mark(socket.as_raw_fd(), mark).context("set SO_MARK on udp outbound")?;
    socket.set_nonblocking(true)?;
    let std_socket: StdUdpSocket = socket.into();
    let udp = tokio::net::UdpSocket::from_std(std_socket)?;
    udp.connect(addr)
        .await
        .with_context(|| format!("connect udp {addr}"))?;
    // 让 tokio 的 readiness 先落到"可写"：新注册的 socket 状态是 unknown，
    // 此时 `try_send` 会返回 WouldBlock 而不是真的发出去（tproxy 的 UDP 快路径
    // 用 try_send，首包会因此被误丢）。
    let _ = tokio::time::timeout(std::time::Duration::from_millis(100), udp.writable()).await;
    Ok(udp)
}

/// 从 `msghdr` 里解析原始目的地址（`IP_RECVORIGDSTADDR` / `IPV6_RECVORIGDSTADDR`）。
///
/// 只依赖 control message 内容，单独拆出来便于单元测试。
pub fn parse_orig_dst_cmsg(
    level: libc::c_int,
    kind: libc::c_int,
    data: &[u8],
) -> Option<SocketAddr> {
    if level == libc::SOL_IP && kind == IP_RECVORIGDSTADDR {
        if data.len() < 8 {
            return None;
        }
        let port = u16::from_be_bytes([data[2], data[3]]);
        let addr = Ipv4Addr::new(data[4], data[5], data[6], data[7]);
        return Some(SocketAddr::V4(SocketAddrV4::new(addr, port)));
    }
    if level == libc::SOL_IPV6 && kind == IPV6_RECVORIGDSTADDR {
        if data.len() < 24 {
            return None;
        }
        let port = u16::from_be_bytes([data[2], data[3]]);
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&data[8..24]);
        return Some(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::from(octets),
            port,
            0,
            0,
        )));
    }
    None
}

fn sockaddr_to_std(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    match storage.ss_family as libc::c_int {
        libc::AF_INET => {
            let sin: &libc::sockaddr_in =
                unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
            let addr = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
            Some(SocketAddr::V4(SocketAddrV4::new(
                addr,
                u16::from_be(sin.sin_port),
            )))
        }
        libc::AF_INET6 => {
            let sin6: &libc::sockaddr_in6 =
                unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
            let addr = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            Some(SocketAddr::V6(SocketAddrV6::new(
                addr,
                u16::from_be(sin6.sin6_port),
                u32::from_be(sin6.sin6_flowinfo),
                sin6.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

/// 一次 `recvmsg`：返回 (负载长度, 来源地址, 原始目的地址)。
fn recvmsg_orig_dst(fd: RawFd, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, SocketAddr)> {
    let mut name: libc::sockaddr_storage = unsafe { mem::zeroed() };
    // IPv4 的 cmsg 需要 CMSG_SPACE(16)，IPv6 需要 CMSG_SPACE(28)；128 字节足够。
    let mut control = [0u8; 128];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_name = &mut name as *mut libc::sockaddr_storage as *mut libc::c_void;
    msg.msg_namelen = mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = control.len() as _;

    let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if msg.msg_flags & libc::MSG_TRUNC != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated udp datagram",
        ));
    }
    let source = sockaddr_to_std(&name)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad source address"))?;

    let mut original = None;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            let header = &*cmsg;
            let data_ptr = libc::CMSG_DATA(cmsg);
            let data_len = header.cmsg_len as usize - (data_ptr as usize - cmsg as usize);
            let data = std::slice::from_raw_parts(data_ptr, data_len);
            if let Some(addr) = parse_orig_dst_cmsg(header.cmsg_level, header.cmsg_type, data) {
                original = Some(addr);
                break;
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    let original = original
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no IP_RECVORIGDSTADDR"))?;
    Ok((n as usize, source, original))
}

/// 带 `IP_RECVORIGDSTADDR` 的 UDP socket，按 tokio `AsyncFd` 异步收包。
pub struct OrigDstSocket {
    inner: AsyncFd<StdUdpSocket>,
}

impl OrigDstSocket {
    pub fn bind(addr: SocketAddr) -> Result<Self> {
        let socket = create_udp_socket(addr, true, true)?;
        // SAFETY: socket 的所有权交给 AsyncFd，进程退出前不会被替换/关闭。
        let inner = unsafe { AsyncFd::register(socket)? };
        Ok(Self { inner })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.get_ref().local_addr()
    }

    /// 收一个数据报，返回 (负载, 来源地址, 原始目的地址)。
    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, SocketAddr)> {
        loop {
            let mut guard = self.inner.readable().await?;
            match guard.try_io(|inner| recvmsg_orig_dst(inner.get_ref().as_raw_fd(), buf)) {
                Ok(result) => return result,
                Err(_would_block) => continue,
            }
        }
    }
}

/// socket 地址显示辅助：IPv6 加方括号。
pub fn display_addr(addr: &SocketAddr) -> String {
    addr.to_string()
}

/// `IpAddr` + 端口，避免到处拆 `SocketAddr` 的 v4/v6。
pub fn socket_addr(ip: IpAddr, port: u16) -> SocketAddr {
    SocketAddr::new(ip, port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ipv4_orig_dst() {
        // sockaddr_in: family(2) port(2, BE) addr(4) zero(8)
        let mut data = [0u8; 16];
        data[2..4].copy_from_slice(&8080u16.to_be_bytes());
        data[4..8].copy_from_slice(&[1, 2, 3, 4]);
        let addr = parse_orig_dst_cmsg(libc::SOL_IP, IP_RECVORIGDSTADDR, &data).unwrap();
        assert_eq!(addr.to_string(), "1.2.3.4:8080");
    }

    #[test]
    fn parse_ipv6_orig_dst() {
        // sockaddr_in6: family(2) port(2) flowinfo(4) addr(16) scope(4)
        let mut data = [0u8; 28];
        data[2..4].copy_from_slice(&443u16.to_be_bytes());
        let mut addr = [0u8; 16];
        addr[0] = 0x20;
        addr[1] = 0x01;
        addr[15] = 1;
        data[8..24].copy_from_slice(&addr);
        let parsed = parse_orig_dst_cmsg(libc::SOL_IPV6, IPV6_RECVORIGDSTADDR, &data).unwrap();
        assert_eq!(parsed.to_string(), "[2001::1]:443");
    }

    #[test]
    fn ignore_unknown_cmsg() {
        assert!(parse_orig_dst_cmsg(libc::SOL_IP, 0, &[0u8; 16]).is_none());
    }
}

/// 带预读前缀的流：嗅探时读出来的字节先吐给上层，再继续读内部连接。
///
/// 用于 `sniff`：读过的字节不能丢，转发/解析时要先消费前缀。
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    position: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            position: 0,
            inner,
        }
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = &mut *self;
        if this.position < this.prefix.len() {
            let remaining = &this.prefix[this.position..];
            let length = remaining.len().min(buffer.remaining());
            buffer.put_slice(&remaining[..length]);
            this.position += length;
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut this.inner).poll_read(context, buffer)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(context, buffer)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

#[cfg(test)]
mod prefixed_stream_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn prefix_is_served_before_inner() {
        let (mut client, server) = tokio::io::duplex(64);
        let mut stream = PrefixedStream::new(b"hello-".to_vec(), server);
        tokio::spawn(async move {
            client.write_all(b"world").await.unwrap();
        });
        let mut buffer = vec![0u8; 11];
        stream.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"hello-world");
    }
}
