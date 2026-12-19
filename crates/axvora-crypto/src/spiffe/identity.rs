use super::SpiffeError;
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct TrustDomain(String);

impl TrustDomain {
    pub fn new(domain: impl Into<String>) -> Result<Self, SpiffeError> {
        let domain = domain.into().to_ascii_lowercase();
        if domain.is_empty()
            || domain.len() > 255
            || !domain.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b".-_".contains(&byte)
            })
        {
            return Err(SpiffeError::InvalidTrustDomain(domain));
        }
        Ok(Self(domain))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for TrustDomain {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Self::new(String::deserialize(deserializer)?).map_err(D::Error::custom)
    }
}

impl fmt::Display for TrustDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A parsed, normalized SPIFFE ID: `spiffe://<trust-domain>/<workload-path>`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct SpiffeId {
    trust_domain: TrustDomain,
    path: String,
}

impl<'de> Deserialize<'de> for SpiffeId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            trust_domain: TrustDomain,
            path: String,
        }

        let fields = Fields::deserialize(deserializer)?;
        Self::new(fields.trust_domain, fields.path).map_err(D::Error::custom)
    }
}

impl SpiffeId {
    pub fn parse(uri: &str) -> Result<Self, SpiffeError> {
        if uri.len() > 2048 {
            return Err(SpiffeError::InvalidPath(uri.to_owned()));
        }
        let (scheme, rest) = uri
            .split_once("://")
            .ok_or_else(|| SpiffeError::InvalidScheme(uri.to_owned()))?;
        if !scheme.eq_ignore_ascii_case("spiffe") {
            return Err(SpiffeError::InvalidScheme(uri.to_owned()));
        }

        let (domain_part, path_part) = rest.split_once('/').unwrap_or((rest, ""));

        let trust_domain = TrustDomain::new(domain_part)?;
        let path = if path_part.is_empty() && !rest.contains('/') {
            String::new()
        } else {
            format!("/{path_part}")
        };
        if !valid_path(&path) {
            return Err(SpiffeError::InvalidPath(path));
        }

        Ok(Self { trust_domain, path })
    }

    pub fn new(trust_domain: TrustDomain, path: impl Into<String>) -> Result<Self, SpiffeError> {
        let path = path.into();
        if !valid_path(&path) || format!("spiffe://{}{path}", trust_domain.as_str()).len() > 2048 {
            return Err(SpiffeError::InvalidPath(path));
        }
        Ok(Self { trust_domain, path })
    }

    pub fn trust_domain(&self) -> &TrustDomain {
        &self.trust_domain
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn uri(&self) -> String {
        if self.path.is_empty() {
            format!("spiffe://{}", self.trust_domain.as_str())
        } else {
            format!(
                "spiffe://{}/{}",
                self.trust_domain.as_str(),
                self.path.trim_start_matches('/')
            )
        }
    }
}

fn valid_path(path: &str) -> bool {
    if path.is_empty() {
        return true;
    }
    let Some(segments) = path.strip_prefix('/') else {
        return false;
    };
    segments.split('/').all(|segment| {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte))
    })
}

impl fmt::Display for SpiffeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.uri())
    }
}
