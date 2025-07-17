use std::{
    env,
    ffi::CStr,
    fs::File,
    io::{BufRead, BufReader},
    mem,
    net::IpAddr,
    ptr,
};

use libc::{
    AF_INET, AF_INET6, SOCK_STREAM, addrinfo, c_char, c_int, malloc, sockaddr, sockaddr_in,
    sockaddr_in6,
};
use trust_dns_client::{
    client::{Client, SyncClient},
    rr::{DNSClass, Name, RecordType},
    udp::UdpClientConnection,
};

/// Resolve a host to either an A or AAAA record using a custom DNS server.
/// Does not support other DNS record types!
/// Returns an Err if either no results are found or the record type isn't supported.
fn resolve_host_with_custom_dns_server(
    host_to_resolve: &str,
    dns_server_address: &str,
) -> Result<Vec<IpAddr>, String> {
    let dns_server_address = format!("{}:53", dns_server_address);
    let dns_connection = UdpClientConnection::new(
        dns_server_address
            .parse()
            .map_err(|e: std::net::AddrParseError| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let dns_client = SyncClient::new(dns_connection);

    let name = Name::from_ascii(host_to_resolve).map_err(|e| e.to_string())?;
    let mut result = Vec::new();

    // retrieve A records
    let response = dns_client
        .query(&name, DNSClass::IN, RecordType::A)
        .map_err(|e| e.to_string())?;
    for answer in response.answers() {
        if let Some(trust_dns_client::rr::RData::A(ip4)) = answer.data() {
            result.push(IpAddr::V4(**ip4));
        }
    }

    // retrieve AAAA records
    let response = dns_client
        .query(&name, DNSClass::IN, RecordType::AAAA)
        .map_err(|e| e.to_string())?;
    for answer in response.answers() {
        if let Some(trust_dns_client::rr::RData::AAAA(ip6)) = answer.data() {
            result.push(IpAddr::V6(**ip6));
        }
    }

    if result.is_empty() {
        return Err("no A or AAAA records".into());
    }

    Ok(result)
}

unsafe fn create_libc_sockaddr_from_ip_address(ip: IpAddr, port: u16) -> *mut sockaddr {
    match ip {
        IpAddr::V4(v4) => {
            let p = unsafe { malloc(mem::size_of::<sockaddr_in>()) } as *mut sockaddr_in;
            unsafe {
                (*p).sin_family = AF_INET as u16;
                (*p).sin_port = port.to_be();
                (*p).sin_addr.s_addr = u32::from(v4).to_be();
                (*p).sin_zero = [0; 8];
            }
            p.cast()
        }
        IpAddr::V6(v6) => {
            let p = unsafe { malloc(mem::size_of::<sockaddr_in6>()) } as *mut sockaddr_in6;
            unsafe {
                (*p).sin6_family = AF_INET6 as u16;
                (*p).sin6_port = port.to_be();
                (*p).sin6_flowinfo = 0;
                (*p).sin6_addr = libc::in6_addr {
                    s6_addr: v6.octets(),
                };
                (*p).sin6_scope_id = 0;
            }
            p.cast()
        }
    }
}

/// Parse the `service` parameter for getaddrinfo.
/// If it is an int, return it (just marks the port),
/// Otherwise, look up the port from `/etc/services`
fn parse_service(service_ptr: *const c_char) -> Result<u16, String> {
    if service_ptr.is_null() {
        return Ok(0);
    }

    let service = unsafe { CStr::from_ptr(service_ptr) }.to_string_lossy();

    if let Ok(port) = service.parse::<u16>() {
        return Ok(port);
    }

    let file =
        File::open("/etc/services").map_err(|e| format!("Cannot open /etc/services: {}", e))?;
    let reader = BufReader::new(file);

    for line in reader.lines() {
        let line = line.map_err(|e| format!("Error reading /etc/services: {}", e))?;
        let line = line.trim();

        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        // Parse line format: "service_name port/protocol [aliases...]"
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 {
            continue;
        }

        let service_name = parts[0];
        let port_proto = parts[1];

        // Check if service name matches (case-insensitive)
        if service_name.eq_ignore_ascii_case(&service) {
            if let Some(port_str) = port_proto.split('/').next() {
                if let Ok(port) = port_str.parse::<u16>() {
                    return Ok(port);
                }
            }
        }

        // Check aliases (parts[2] and beyond)
        for alias in parts.iter().skip(2) {
            if alias.eq_ignore_ascii_case(&service) {
                if let Some(port_str) = port_proto.split('/').next() {
                    if let Ok(port) = port_str.parse::<u16>() {
                        return Ok(port);
                    }
                }
            }
        }
    }

    Err(format!("Service '{}' not found", service))
}

/// This is the override for libc's `getaddrinfo` function.
/// It checks if a custom DNS server was set. If so, it attempts to resolve the host as
/// an A/AAAA record using that DNS server.
/// If it fails, or if the `OVERRIDE_DNS_SERVER` environment variable is not set,
/// it falls back to the original `getaddrinfo` implementation provided by libc.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn getaddrinfo(
    node: *const c_char,
    service: *const c_char,
    hints: *const addrinfo,
    res: *mut *mut addrinfo,
) -> c_int {
    if let Ok(dns) = env::var("OVERRIDE_DNS_SERVER") {
        eprintln!("DNS_RESOLVE_OVERRIDE: USING CUSTOM DNS SERVER={}", dns);
        if !node.is_null() {
            let host = unsafe { CStr::from_ptr(node) }.to_string_lossy();
            let port = match parse_service(service) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("DNS_RESOLVE_OVERRIDE: Failed to parse service: {}", e);
                    return libc::EAI_NONAME;
                }
            };

            eprintln!(
                "DNS_RESOLVE_OVERRIDE: Resolving host={} service={}",
                host, port
            );
            match resolve_host_with_custom_dns_server(&host, &dns) {
                Ok(ips) => {
                    let mut head: *mut addrinfo = ptr::null_mut();
                    let mut tail: *mut addrinfo = ptr::null_mut();

                    for ip in ips {
                        let ai = unsafe { malloc(mem::size_of::<addrinfo>()) } as *mut addrinfo;

                        unsafe {
                            ptr::write(
                                ai,
                                addrinfo {
                                    ai_flags: 0,
                                    ai_family: match ip {
                                        IpAddr::V4(_) => AF_INET,
                                        IpAddr::V6(_) => AF_INET6,
                                    },
                                    ai_socktype: SOCK_STREAM,
                                    ai_protocol: 0,
                                    ai_addrlen: if ip.is_ipv4() {
                                        mem::size_of::<sockaddr_in>() as u32
                                    } else {
                                        mem::size_of::<sockaddr_in6>() as u32
                                    },
                                    ai_addr: create_libc_sockaddr_from_ip_address(ip, port),
                                    ai_canonname: ptr::null_mut(),
                                    ai_next: ptr::null_mut(),
                                },
                            );
                        }

                        if head.is_null() {
                            head = ai;
                            tail = ai;
                        } else {
                            unsafe { (*tail).ai_next = ai };
                            tail = ai;
                        }
                    }

                    unsafe { *res = head };
                    return 0; // success
                }
                Err(_) => {
                    // fall through to libc's API
                }
            }
        }

        eprintln!(
            "DNS_RESOLVE_OVERRIDE: CUSTOM DNS SERVER={} did not resolve host, falling back to default getaddrinfo",
            dns
        );
    }

    // fallback: call the “real” getaddrinfo
    let sym = unsafe { CStr::from_bytes_with_nul_unchecked(b"getaddrinfo\0") };
    let f: extern "C" fn(
        *const c_char,
        *const c_char,
        *const addrinfo,
        *mut *mut addrinfo,
    ) -> c_int = unsafe { mem::transmute(libc::dlsym(libc::RTLD_NEXT, sym.as_ptr())) };
    f(node, service, hints, res)
}
