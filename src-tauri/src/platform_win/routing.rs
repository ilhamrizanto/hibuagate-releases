use crate::error::{AppError, AppResult};
use ipnet::Ipv4Net;
use serde::Serialize;
use std::net::Ipv4Addr;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PhysicalGateway {
    pub next_hop: String,
    pub interface_index: u32,
    pub interface_luid: u64,
}

#[cfg(windows)]
mod win_impl {
    use super::*;
    use windows::Win32::Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR};
    use windows::Win32::NetworkManagement::IpHelper::{
        CreateIpForwardEntry2, DeleteIpForwardEntry2, GetBestRoute2, InitializeIpForwardEntry,
        MIB_IPFORWARD_ROW2,
    };
    use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows::Win32::Networking::WinSock::{
        AF_INET, IN_ADDR, IN_ADDR_0, MIB_IPPROTO_NETMGMT, SOCKADDR_IN, SOCKADDR_INET,
    };

    pub fn ipv4_to_sockaddr_inet(ip: Ipv4Addr) -> SOCKADDR_INET {
        let mut addr = SOCKADDR_INET::default();
        let octets = ip.octets();
        let sin = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(octets),
                },
            },
            ..Default::default()
        };
        addr.Ipv4 = sin;
        addr
    }

    pub fn sockaddr_inet_to_ipv4(addr: &SOCKADDR_INET) -> Ipv4Addr {
        let raw = unsafe { addr.Ipv4.sin_addr.S_un.S_addr };
        Ipv4Addr::from(raw.to_ne_bytes())
    }

    pub fn detect_physical_gateway() -> AppResult<PhysicalGateway> {
        let destination = ipv4_to_sockaddr_inet(Ipv4Addr::new(1, 1, 1, 1));
        let mut best_route = MIB_IPFORWARD_ROW2::default();
        let mut best_source = SOCKADDR_INET::default();

        let status = unsafe {
            GetBestRoute2(
                None,
                0,
                None,
                &destination,
                0,
                &mut best_route,
                &mut best_source,
            )
        };

        if status != NO_ERROR {
            return Err(AppError::Tunnel(format!(
                "Win32 GetBestRoute2 gagal mendeteksi gateway fisik (kode: {}).",
                status.0
            )));
        }

        let next_hop = sockaddr_inet_to_ipv4(&best_route.NextHop);
        let luid_val = unsafe { best_route.InterfaceLuid.Value };

        Ok(PhysicalGateway {
            next_hop: next_hop.to_string(),
            interface_index: best_route.InterfaceIndex,
            interface_luid: luid_val,
        })
    }

    pub fn add_ipv4_route(cidr: Ipv4Net, gateway: &PhysicalGateway) -> AppResult<()> {
        let next_hop_ip: Ipv4Addr = gateway
            .next_hop
            .parse()
            .map_err(|_| AppError::Validation("Next hop IPv4 tidak valid.".into()))?;

        let mut row = MIB_IPFORWARD_ROW2::default();
        unsafe {
            InitializeIpForwardEntry(&mut row);
        }
        row.InterfaceIndex = gateway.interface_index;
        row.InterfaceLuid = NET_LUID_LH {
            Value: gateway.interface_luid,
        };
        row.DestinationPrefix.Prefix = ipv4_to_sockaddr_inet(cidr.network());
        row.DestinationPrefix.PrefixLength = cidr.prefix_len();
        row.NextHop = ipv4_to_sockaddr_inet(next_hop_ip);
        row.Metric = 5;
        row.Protocol = MIB_IPPROTO_NETMGMT;

        let status = unsafe { CreateIpForwardEntry2(&row) };
        if status == NO_ERROR || status == ERROR_OBJECT_ALREADY_EXISTS {
            return Ok(());
        }

        if status.0 == 5 {
            return Err(AppError::Tunnel(
                "Akses ditolak saat memasang rute bypass (jalankan HibuaGate sebagai Administrator)."
                    .into(),
            ));
        }

        Err(AppError::Tunnel(format!(
            "CreateIpForwardEntry2 gagal untuk {} (kode Win32: {}).",
            cidr, status.0
        )))
    }

    pub fn delete_ipv4_route(
        cidr: Ipv4Net,
        next_hop: Ipv4Addr,
        interface_index: u32,
    ) -> AppResult<()> {
        let mut row = MIB_IPFORWARD_ROW2::default();
        unsafe {
            InitializeIpForwardEntry(&mut row);
        }
        row.InterfaceIndex = interface_index;
        row.DestinationPrefix.Prefix = ipv4_to_sockaddr_inet(cidr.network());
        row.DestinationPrefix.PrefixLength = cidr.prefix_len();
        row.NextHop = ipv4_to_sockaddr_inet(next_hop);

        let status = unsafe { DeleteIpForwardEntry2(&row) };
        if status == NO_ERROR || status == ERROR_NOT_FOUND {
            return Ok(());
        }

        Err(AppError::Tunnel(format!(
            "DeleteIpForwardEntry2 gagal untuk {} (kode Win32: {}).",
            cidr, status.0
        )))
    }
}

#[cfg(not(windows))]
mod win_impl {
    use super::*;

    pub fn detect_physical_gateway() -> AppResult<PhysicalGateway> {
        Err(AppError::Tunnel(
            "IpHlpApi hanya didukung pada Windows.".into(),
        ))
    }

    pub fn add_ipv4_route(_cidr: Ipv4Net, _gateway: &PhysicalGateway) -> AppResult<()> {
        Err(AppError::Tunnel(
            "IpHlpApi hanya didukung pada Windows.".into(),
        ))
    }

    pub fn delete_ipv4_route(
        _cidr: Ipv4Net,
        _next_hop: Ipv4Addr,
        _interface_index: u32,
    ) -> AppResult<()> {
        Err(AppError::Tunnel(
            "IpHlpApi hanya didukung pada Windows.".into(),
        ))
    }
}

pub use win_impl::{add_ipv4_route, delete_ipv4_route, detect_physical_gateway};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(windows)]
    fn ipv4_sockaddr_roundtrip_preserves_octets() {
        let ip = Ipv4Addr::new(192, 168, 10, 1);
        let sock = win_impl::ipv4_to_sockaddr_inet(ip);
        let back = win_impl::sockaddr_inet_to_ipv4(&sock);
        assert_eq!(back, ip);
    }

    #[test]
    #[cfg(windows)]
    fn detect_physical_gateway_runs_without_panic() {
        // Di mesin dengan koneksi jaringan aktif, ini mengembalikan gateway nyata;
        // jika offline pun harus mengembalikan Err terstruktur, bukan panic.
        let _ = detect_physical_gateway();
    }
}
