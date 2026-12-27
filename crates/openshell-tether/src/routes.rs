// SPDX-License-Identifier: Apache-2.0

//! Ordered, bounded outbound tether destination lists.

use openshell_core::{Error, Result};

/// One to eight administrator-approved connection candidates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Routes {
    values: Vec<String>,
}

impl Routes {
    /// Parse and validate ordered administrator-supplied destinations.
    pub fn parse(values: &[String]) -> Result<Self> {
        if values.is_empty() {
            return Err(Error::config("tether routes require at least one address"));
        }
        if values.len() > 8 {
            return Err(Error::config(
                "tether routes accept at most eight addresses",
            ));
        }
        let mut normalized = Vec::with_capacity(values.len());
        let mut destinations = std::collections::HashSet::with_capacity(values.len());
        for value in values {
            let value = value.trim();
            if value.is_empty() {
                return Err(Error::config("tether route address cannot be empty"));
            }
            let (host, port) = split_host_port(value)?;
            let host = host.parse::<std::net::IpAddr>().map_or_else(
                |_| host.trim_end_matches('.').to_ascii_lowercase(),
                |ip| ip.to_string(),
            );
            if !destinations.insert((host, port)) {
                return Err(Error::config(format!(
                    "tether route address '{value}' is duplicated"
                )));
            }
            normalized.push(value.to_string());
        }
        Ok(Self { values: normalized })
    }

    /// The ordered destination strings.
    #[must_use]
    pub fn addresses(&self) -> &[String] {
        &self.values
    }

    /// Consume the routes and return their ordered destination strings.
    #[must_use]
    pub fn into_inner(self) -> Vec<String> {
        self.values
    }
}

fn split_host_port(value: &str) -> Result<(&str, u16)> {
    if let Some(rest) = value.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| Error::config("tether IPv6 route is missing ']'"))?;
        let host = &rest[..end];
        let suffix = &rest[end + 1..];
        let port = suffix
            .strip_prefix(':')
            .ok_or_else(|| Error::config("tether IPv6 route is missing a port"))?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(Error::config("tether bracketed route host must be IPv6"));
        }
        return Ok((host, parse_port(port)?));
    }

    let Some((host, port)) = value.rsplit_once(':') else {
        return Err(Error::config("tether route is missing a port"));
    };
    if host.is_empty() || host.contains(':') {
        return Err(Error::config("tether IPv6 route hosts must be bracketed"));
    }
    if host.parse::<std::net::Ipv4Addr>().is_err()
        && (host.len() > 254
            || host
                .strip_suffix('.')
                .unwrap_or(host)
                .split('.')
                .any(|label| {
                    label.is_empty()
                        || label.len() > 63
                        || label.starts_with('-')
                        || label.ends_with('-')
                        || !label
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                }))
    {
        return Err(Error::config(
            "tether route host must be an IP address or DNS name",
        ));
    }
    Ok((host, parse_port(port)?))
}

fn parse_port(value: &str) -> Result<u16> {
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Error::config("tether route port must contain only digits"));
    }
    let port = value
        .parse::<u16>()
        .map_err(|_| Error::config(format!("tether route has invalid port '{value}'")))?;
    if port == 0 {
        return Err(Error::config("tether route port cannot be zero"));
    }
    Ok(port)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn routes(values: &[&str]) -> Result<Routes> {
        let values = values
            .iter()
            .copied()
            .map(str::to_string)
            .collect::<Vec<_>>();
        Routes::parse(&values)
    }

    #[test]
    fn tether_routes_parse_valid_lists() {
        let parsed = routes(&["example.test:18443", "[2001:db8::1]:443"]).unwrap();
        assert_eq!(
            parsed.addresses(),
            ["example.test:18443", "[2001:db8::1]:443"]
        );
    }

    #[test]
    fn tether_routes_reject_invalid_lists() {
        for invalid in [
            Vec::new(),
            vec!["example.test:0"],
            vec!["example.test:65536"],
            vec!["example.test"],
            vec!["[2001:db8::1:443"],
            vec!["2001:db8::1:443"],
            vec!["example.test:18443", "EXAMPLE.TEST:18443"],
        ] {
            let values = invalid
                .iter()
                .copied()
                .map(str::to_string)
                .collect::<Vec<_>>();
            assert!(Routes::parse(&values).is_err(), "{invalid:?}");
        }
    }
}
