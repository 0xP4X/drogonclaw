use futures_util::StreamExt;
use std::net::IpAddr;
use std::time::Duration;
use tokio::net::{TcpStream, lookup_host};

pub fn parse_spec(spec: &str) -> Result<Vec<u16>, String> {
    if spec.trim().eq_ignore_ascii_case("none") {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (lo, hi) = match part.split_once('-') {
            Some((a, b)) => (a.trim(), b.trim()),
            None => (part, part),
        };
        let lo: u16 = lo.parse().map_err(|_| format!("bad port {lo:?}"))?;
        let hi: u16 = hi.parse().map_err(|_| format!("bad port {hi:?}"))?;
        if lo == 0 || hi < lo {
            return Err(format!("bad port range {part:?}"));
        }
        for p in lo..=hi {
            out.push(p);
            if out.len() > 65535 {
                return Err("too many ports".into());
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

pub async fn scan(host: &str, ports: &[u16], timeout: Duration, concurrency: usize) -> Result<(IpAddr, Vec<u16>), String> {
    let mut addrs = lookup_host((host, 0)).await.map_err(|e| format!("resolve {host}: {e}"))?;
    let ip = addrs.next().map(|a| a.ip()).ok_or_else(|| format!("no address for {host}"))?;
    let mut open: Vec<u16> = futures_util::stream::iter(ports.to_vec())
        .map(|port| async move {
            match tokio::time::timeout(timeout, TcpStream::connect((ip, port))).await {
                Ok(Ok(_)) => Some(port),
                _ => None,
            }
        })
        .buffer_unordered(concurrency.max(1))
        .filter_map(|p| async move { p })
        .collect()
        .await;
    open.sort_unstable();
    Ok((ip, open))
}

#[cfg(test)]
mod tests {
    use super::parse_spec;

    #[test]
    fn port_specs_parse_lists_ranges_and_none() {
        assert_eq!(parse_spec("80,443").unwrap(), vec![80, 443]);
        assert_eq!(parse_spec("3,1-3").unwrap(), vec![1, 2, 3]);
        assert!(parse_spec("none").unwrap().is_empty());
        assert!(parse_spec("0").is_err());
        assert!(parse_spec("9-2").is_err());
        assert!(parse_spec("abc").is_err());
    }
}
