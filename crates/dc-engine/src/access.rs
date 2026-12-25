use crate::checks::mask_emails;
use crate::model::{Endpoint, Evidence, Finding, Severity};
use crate::net::{NetError, Web};
use futures_util::StreamExt;
use reqwest::Url;

const SENSITIVE: &[&str] = &[
    "user", "admin", "basket", "order", "address", "card", "wallet", "profile", "account", "feedback", "complaint", "delivery", "secret", "payment", "invoice", "customer",
];

pub struct Access {
    pub findings: Vec<Finding>,
    pub compared: usize,
    pub authenticated_only: usize,
    pub stopped: Option<String>,
}

async fn compare(auth: Web, anon: Web, ep: Endpoint) -> Result<(Option<Finding>, bool), NetError> {
    let url = Url::parse(&ep.url).map_err(|e| NetError::Transport(e.to_string()))?;
    let path = url.path().to_ascii_lowercase();
    if path.contains("login") {
        return Ok((None, false));
    }
    let authed = auth.get(&url).await?;
    if authed.status != 200 || authed.body.trim().len() < 20 || !authed.content_type().contains("json") {
        return Ok((None, false));
    }
    let anonymous = anon.get(&url).await?;
    if anonymous.status == 401 || anonymous.status == 403 {
        return Ok((None, true));
    }
    if anonymous.status != 200 || anonymous.body.trim() != authed.body.trim() {
        return Ok((None, false));
    }
    let sensitive = SENSITIVE.iter().any(|w| path.contains(w));
    let excerpt: String = anonymous.body.chars().take(160).collect::<String>().replace(['\n', '\r'], " ");
    let finding = Finding {
        check: "anonymous-access".into(),
        title: if sensitive {
            "JSON data for a logged-in user is also returned without login".into()
        } else {
            "JSON response is the same without login".into()
        },
        severity: if sensitive { Severity::Medium } else { Severity::Info },
        agent: "access".into(),
        url: ep.url.clone(),
        param: None,
        evidence: Evidence { request: anonymous.request.clone(), status: anonymous.status, excerpt: mask_emails(&excerpt) },
    };
    Ok((Some(finding), false))
}

pub async fn run(auth: &Web, anon: &Web, endpoints: Vec<Endpoint>, limit: usize, concurrency: usize) -> Access {
    let candidates: Vec<Endpoint> = endpoints.into_iter().filter(|e| e.method == "GET" && e.params.is_empty()).take(limit).collect();
    let results: Vec<Result<(Option<Finding>, bool), NetError>> = futures_util::stream::iter(candidates)
        .map(|ep| {
            let a = auth.agent_view();
            let n = anon.agent_view();
            async move { compare(a, n, ep).await }
        })
        .buffer_unordered(concurrency.max(1))
        .collect()
        .await;
    let mut access = Access { findings: Vec::new(), compared: 0, authenticated_only: 0, stopped: None };
    for result in results {
        match result {
            Ok((finding, auth_only)) => {
                access.compared += 1;
                if auth_only {
                    access.authenticated_only += 1;
                }
                if let Some(f) = finding {
                    access.findings.push(f);
                }
            }
            Err(NetError::BudgetExhausted) => access.stopped = Some(NetError::BudgetExhausted.to_string()),
            Err(_) => {}
        }
    }
    access
}
