use std::collections::HashMap;
use std::ops::Deref;
use std::sync::Arc;
use std::{borrow::Borrow, net::IpAddr, time::Duration};

use crate::dns_client::{LookupOptions, NameServer};

use crate::infra::ipset::{IpMap, IpSet};
use crate::infra::ping::{PingError, PingOutput};
use crate::third_ext::FutureTimeoutExt;
use crate::{
    config::{ResponseMode, SpeedCheckMode, SpeedCheckModeList},
    dns::*,
    dns_client::{DnsClient, GenericResolver, NameServerGroup},
    dns_error::LookupError,
    log::{debug, error},
    middleware::*,
};

use crate::libdns::proto::rr::domain::usage::LOCAL;
use crate::libdns::proto::{AuthorityData, op::ResponseCode, rr::rdata::opt::EdnsCode};
use futures::FutureExt;
use rr::rdata::opt::EdnsOption;
use tokio::time::sleep;

pub struct NameServerMiddleware {
    client: DnsClient,
}

impl NameServerMiddleware {
    pub fn new(client: DnsClient) -> Self {
        Self { client }
    }
}

#[async_trait::async_trait]
impl Middleware<DnsContext, DnsRequest, DnsResponse, DnsError> for NameServerMiddleware {
    #[inline]
    async fn handle(
        &self,
        ctx: &mut DnsContext,
        req: &DnsRequest,
        _next: crate::middleware::Next<'_, DnsContext, DnsRequest, DnsResponse, DnsError>,
    ) -> Result<DnsResponse, DnsError> {
        let name: &Name = req.query().name().borrow();
        let rtype = req.query().query_type();

        let client = &self.client;

        if rtype.is_ip_addr()
            && let Some(lookup) = client.lookup_nameserver(name.clone(), rtype).await
        {
            debug!(
                "lookup nameserver {} {} ip {:?}",
                name,
                rtype,
                lookup
                    .answers()
                    .iter()
                    .filter_map(|record| record.data().ip_addr())
                    .collect::<Vec<_>>()
            );
            ctx.no_cache = true;
            return Ok(lookup);
        }

        let lookup_options = LookupOptions {
            is_dnssec: req.is_dnssec(),
            record_type: rtype,
            client_subnet: req
                .extensions()
                .as_ref()
                .and_then(|edns| {
                    edns.option(EdnsCode::Subnet).and_then(|opt| match opt {
                        EdnsOption::Subnet(subnet) => Some(*subnet),
                        _ => None,
                    })
                })
                .or_else(|| ctx.domain_rule.get_ref(|r| r.subnet.as_ref()).cloned()),
        };

        // skip nameserver rule
        if ctx.server_opts.no_rule_nameserver() {
            return client.lookup(name.clone(), lookup_options).await;
        }

        let group_name = ctx.server_group_name().to_string();

        let name_server = {
            let name_server = if ctx.cfg().mdns_lookup() && LOCAL.zone_of(name) {
                client.get_server_group("mdns").await
            } else {
                None
            };

            let name_server = match name_server {
                Some(ns) => Some(ns),
                None => client.get_server_group(group_name.as_ref()).await,
            };

            match name_server {
                Some(ns) => ns,
                None => {
                    error!("no available nameserver found for {}", name);
                    return Err(ProtoErrorKind::NoConnections.into());
                }
            }
        };

        debug!(
            "query name: {} type: {}{} via [Group: {}]",
            name,
            rtype,
            match lookup_options.client_subnet.as_ref() {
                Some(subnet) => format!("\tsubnet: {}/{}", subnet.addr(), subnet.scope_prefix()),
                None => String::with_capacity(0),
            },
            group_name
        );

        ctx.source = LookupFrom::Server(group_name.to_string());

        if rtype.is_ip_addr() {
            let cfg = ctx.cfg();

            let mut opts = match ctx.domain_rule.as_ref() {
                Some(rule) => LookupIpOptions {
                    response_strategy: rule
                        .get(|n| n.response_mode)
                        .unwrap_or_else(|| cfg.response_mode()),
                    speed_check_mode: match rule.speed_check_mode.as_ref() {
                        Some(mode) => Some(mode.clone()),
                        None => cfg.speed_check_mode().cloned(),
                    },
                    no_speed_check: ctx.server_opts.no_speed_check(),
                    ignore_ip: cfg.ignore_ip().clone(),
                    blacklist_ip: cfg.blacklist_ip().clone(),
                    whitelist_ip: cfg.whitelist_ip().clone(),
                    ip_alias: cfg.ip_alias().clone(),
                    lookup_options,
                },
                None => LookupIpOptions {
                    response_strategy: cfg.response_mode(),
                    speed_check_mode: cfg.speed_check_mode().cloned(),
                    no_speed_check: ctx.server_opts.no_speed_check(),
                    ignore_ip: cfg.ignore_ip().clone(),
                    blacklist_ip: cfg.blacklist_ip().clone(),
                    whitelist_ip: cfg.whitelist_ip().clone(),
                    ip_alias: cfg.ip_alias().clone(),
                    lookup_options,
                },
            };

            if ctx.server_opts.is_background {
                opts.response_strategy = ResponseMode::FastestIp;
            }

            lookup_ip(name_server.deref(), name.clone(), &opts).await
        } else {
            name_server.lookup(name.clone(), lookup_options).await
        }
        .map(|res| res.with_name_server_group(group_name.to_string()))
    }
}

struct LookupIpOptions {
    response_strategy: ResponseMode,
    speed_check_mode: Option<SpeedCheckModeList>,
    no_speed_check: bool,
    ignore_ip: Arc<IpSet>,
    whitelist_ip: Arc<IpSet>,
    blacklist_ip: Arc<IpSet>,
    ip_alias: Arc<IpMap<Arc<[IpAddr]>>>,
    lookup_options: LookupOptions,
}

impl Deref for LookupIpOptions {
    type Target = LookupOptions;

    fn deref(&self) -> &Self::Target {
        &self.lookup_options
    }
}

impl From<LookupIpOptions> for LookupOptions {
    fn from(value: LookupIpOptions) -> Self {
        value.lookup_options
    }
}

impl From<&LookupIpOptions> for LookupOptions {
    fn from(value: &LookupIpOptions) -> Self {
        value.lookup_options.clone()
    }
}

async fn lookup_ip(
    server: &NameServerGroup,
    name: Name,
    options: &LookupIpOptions,
) -> Result<DnsResponse, LookupError> {
    use ResponseMode::*;
    use futures_util::future::{Either, select, select_all};

    assert!(options.record_type.is_ip_addr());

    let mut query_tasks = server
        .iter()
        .map(|ns| per_nameserver_lookup_ip(ns, name.clone(), options).boxed())
        .collect::<Vec<_>>();

    if query_tasks.is_empty() {
        return Err(ProtoErrorKind::NoConnections.into());
    }

    // ignore speed check
    let mut response_strategy = if options.no_speed_check || options.speed_check_mode.is_none() {
        FastestResponse
    } else {
        options.response_strategy
    };

    let mut speed_check_mode = options
        .speed_check_mode
        .as_ref()
        .map(|m| m.as_slice())
        .unwrap_or_default();

    if speed_check_mode.iter().any(|m| m.is_none()) {
        response_strategy = FastestResponse; // ignore speed check
        speed_check_mode = &[];
    }

    let mut ok_tasks = vec![];
    let mut err_tasks = vec![];

    let selected_ip = match response_strategy {
        FirstPing => {
            let mut ping_tasks = vec![];
            let mut fastest_ip = None;
            loop {
                let (ping_res, query_res) = match (query_tasks.len(), ping_tasks.len()) {
                    (0, 0) => break,
                    (0, _) => {
                        let (fastest_ip, _, rest) = select_all(ping_tasks).await;
                        ping_tasks = rest;
                        (fastest_ip, None)
                    }
                    (_, 0) => {
                        let (res, _idx, rest) = select_all(query_tasks).await;
                        query_tasks = rest;
                        (None, Some(res))
                    }
                    _ => {
                        let a = select_all(ping_tasks);
                        let b = select_all(query_tasks);
                        let c = select(a, b).await;
                        match c {
                            Either::Left(((fastest_ip, _, rest), other)) => {
                                ping_tasks = rest;
                                query_tasks = other.into_inner();
                                (fastest_ip, None)
                            }
                            Either::Right(((res, _, rest), other)) => {
                                query_tasks = rest;
                                ping_tasks = other.into_inner();
                                (None, Some(res))
                            }
                        }
                    }
                };

                if let Some(ip) = ping_res {
                    fastest_ip = Some(ip);
                    break;
                }

                match query_res {
                    Some(v) => match v {
                        Ok(lookup) => {
                            let ip_addrs = lookup.ip_addrs();
                            if ip_addrs.len() == 1 {
                                return Ok(lookup);
                            }
                            ok_tasks.push(lookup);
                            ping_tasks.push(
                                multi_mode_ping_fastest(
                                    name.clone(),
                                    ip_addrs,
                                    speed_check_mode.to_vec(),
                                )
                                .boxed(),
                            );
                        }
                        Err(err) => {
                            err_tasks.push(err);
                        }
                    },
                    None => break,
                }
            }

            match fastest_ip {
                Some(ip) => Some(ip),
                None => {
                    let ip_addr_stats = ok_tasks.iter().flat_map(|r| r.ip_addrs()).fold(
                        HashMap::<IpAddr, usize>::new(),
                        |mut map, ip| {
                            map.entry(ip).and_modify(|n| *n += 1).or_insert(1);
                            map
                        },
                    );
                    ip_addr_stats
                        .into_iter()
                        .max_by_key(|(_, n)| *n)
                        .map(|(ip, _)| ip)
                }
            }
        }
        FastestIp => {
            let mut ping_tasks = vec![];

            let mut ip_addr_stats = HashMap::new();

            let mut fastest_ip: Option<PingOutput> = None;

            loop {
                #[allow(clippy::type_complexity)]
                let (ping_res, query_res): (
                    Option<Result<PingOutput, PingError>>,
                    Option<Result<DnsResponse, DnsError>>,
                ) = match (query_tasks.len(), ping_tasks.len()) {
                    (0, 0) => break,
                    (0, _) => {
                        let (res, _idx, rest) = select_all(ping_tasks).await;
                        ping_tasks = rest;
                        (Some(res), None)
                    }
                    (_, 0) => {
                        let (res, _idx, rest) = select_all(query_tasks).await;
                        query_tasks = rest;
                        (None, Some(res))
                    }
                    _ => {
                        let a = select_all(ping_tasks);
                        let b = select_all(query_tasks);
                        let c = select(a, b).await;
                        match c {
                            Either::Left(((res, _, rest), other)) => {
                                ping_tasks = rest;
                                query_tasks = other.into_inner();
                                (Some(res), None)
                            }
                            Either::Right(((res, _, rest), other)) => {
                                query_tasks = rest;
                                ping_tasks = other.into_inner();
                                (None, Some(res))
                            }
                        }
                    }
                };

                if let Some(Ok(out)) = ping_res
                    && match fastest_ip.as_ref() {
                        Some(t) => out.elapsed() < t.elapsed(),
                        None => {
                            // first get speed, add timeout
                            query_tasks = query_tasks
                                .into_iter()
                                .map(|q| {
                                    async {
                                        match q.timeout(Duration::from_millis(200)).await {
                                            Ok(t) => t,
                                            Err(_) => Err(ProtoErrorKind::Timeout.into()),
                                        }
                                    }
                                    .boxed()
                                })
                                .collect();

                            true
                        }
                    }
                {
                    fastest_ip = Some(out);
                }

                if let Some(res) = query_res {
                    match res {
                        Ok(lookup) => {
                            let ip_addrs = lookup.ip_addrs();

                            for ip_addr in &ip_addrs {
                                *ip_addr_stats.entry(*ip_addr).or_insert_with(|| {
                                    ping_tasks.push(
                                        multi_mode_ping(
                                            name.clone(),
                                            *ip_addr,
                                            speed_check_mode.to_vec(),
                                        )
                                        .boxed(),
                                    );
                                    0u8
                                }) += 1;
                            }
                            ok_tasks.push(lookup);
                        }
                        Err(err) => {
                            err_tasks.push(err);
                        }
                    }
                }
            }

            match fastest_ip {
                Some(fastest_ip) => Some(fastest_ip.dest().ip_addr()),
                None => ip_addr_stats
                    .into_iter()
                    .max_by_key(|(_, n)| *n)
                    .map(|(ip, _)| ip),
            }
        }
        FastestResponse => {
            return fastest_response(query_tasks, options.record_type, NEGATIVE_ANSWER_GRACE).await;
        }
    };

    if let Some(selected_ip) = selected_ip {
        for mut res in ok_tasks {
            let record = res
                .take_answers()
                .into_iter()
                .find(|r| matches!(r.data().ip_addr(), Some(ip) if ip == selected_ip));
            if let Some(record) = record {
                res.add_answer(record);
                return Ok(res);
            }
        }
        unreachable!()
    }

    match ok_tasks.into_iter().next() {
        Some(lookup) => Ok(lookup),
        None => match err_tasks.into_iter().next() {
            Some(err) => Err(err),
            None => unreachable!(),
        },
    }
}

/// How long a well-formed negative answer (NOERROR or NXDOMAIN with an SOA)
/// waits for a slower upstream to come back with addresses before it is
/// returned.
const NEGATIVE_ANSWER_GRACE: Duration = Duration::from_millis(400);

/// How useful an upstream result is, from worst to best.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum AnswerRank {
    /// The lookup failed (timeout, no connection, filtered to nothing).
    Error,
    /// A response that is neither a positive nor a well-formed negative:
    /// SERVFAIL, REFUSED, or an empty answer without an SOA.
    Unusable,
    /// NXDOMAIN or NODATA with an SOA in the authority section.
    Negative,
    /// At least one record of the queried type.
    Positive,
}

fn rank_answer(res: &Result<DnsResponse, LookupError>, record_type: RecordType) -> AnswerRank {
    match res {
        Ok(res) if res.answers().iter().any(|r| r.record_type() == record_type) => {
            AnswerRank::Positive
        }
        Ok(res)
            if matches!(
                res.response_code(),
                ResponseCode::NoError | ResponseCode::NXDomain
            ) && res
                .authorities()
                .iter()
                .any(|r| r.record_type() == RecordType::SOA) =>
        {
            AnswerRank::Negative
        }
        Ok(_) => AnswerRank::Unusable,
        Err(err) if err.is_soa() => AnswerRank::Negative,
        Err(_) => AnswerRank::Error,
    }
}

/// `response-mode fastest-response`: the first upstream answer that carries
/// addresses wins.
///
/// Anything else does not end the race on its own. A fast empty NOERROR, a
/// SERVFAIL or a transport error from one upstream must not hide the addresses
/// a slower upstream is about to return. A well-formed negative answer only
/// starts a `grace` timer; if no addresses arrive before it expires (or every
/// upstream has answered) the best result seen so far is returned, preferring
/// a well-formed negative over an unusable response over an error.
async fn fastest_response<F>(
    mut tasks: Vec<F>,
    record_type: RecordType,
    grace: Duration,
) -> Result<DnsResponse, LookupError>
where
    F: std::future::Future<Output = Result<DnsResponse, LookupError>> + Unpin,
{
    use futures_util::future::{Either, select, select_all};

    let mut best: Option<(AnswerRank, Result<DnsResponse, LookupError>)> = None;
    let mut deadline = None;

    while !tasks.is_empty() {
        let next = select_all(tasks);
        let (res, rest) = match deadline.as_mut() {
            None => {
                let (res, _idx, rest) = next.await;
                (res, rest)
            }
            Some(deadline) => match select(next, deadline).await {
                Either::Left(((res, _idx, rest), _)) => (res, rest),
                Either::Right(_) => break,
            },
        };
        tasks = rest;

        let rank = rank_answer(&res, record_type);
        if rank == AnswerRank::Positive {
            return res;
        }
        if rank == AnswerRank::Negative && deadline.is_none() {
            deadline = Some(Box::pin(sleep(grace)));
        }
        if best.as_ref().is_none_or(|(best, _)| rank > *best) {
            best = Some((rank, res));
        }
    }

    match best {
        Some((_, res)) => res,
        None => Err(ProtoErrorKind::NoConnections.into()),
    }
}

async fn multi_mode_ping_fastest(
    name: Name,
    ip_addrs: Vec<IpAddr>,
    modes: Vec<SpeedCheckMode>,
) -> Option<IpAddr> {
    use crate::infra::ping::{PingOptions, ping_fastest};
    let duration = Duration::from_millis(200);
    let ping_ops = PingOptions::default().with_timeout_secs(2);

    let mut fastest_ip = None;

    for mode in &modes {
        debug!("Speed test {} {:?} ping {:?}", name, mode, ip_addrs);
        let dests = mode.to_ping_addrs(&ip_addrs);

        let ping_task = ping_fastest(dests, ping_ops).boxed();
        let timeout_task = sleep(duration).boxed();
        match futures_util::future::select(ping_task, timeout_task).await {
            futures::future::Either::Left((ping_res, _)) => {
                match ping_res {
                    Ok(ping_out) => {
                        // ping success
                        let ip = ping_out.dest().ip_addr();
                        debug!(
                            "The fastest ip of {} is {}, delay: {:?}",
                            name,
                            ip,
                            ping_out.elapsed()
                        );
                        fastest_ip = Some(ip);
                        break;
                    }
                    Err(_) => continue,
                }
            }
            futures::future::Either::Right((_, _)) => {
                // timeout
                continue;
            }
        }
    }

    fastest_ip
}

async fn multi_mode_ping(
    name: Name,
    ip_addr: IpAddr,
    modes: Vec<SpeedCheckMode>,
) -> Result<PingOutput, PingError> {
    use crate::infra::ping::{PingOptions, ping};
    let duration = Duration::from_millis(200);
    let ping_ops = PingOptions::default().with_timeout_secs(2);

    for mode in &modes {
        let dest = match mode.to_ping_addr(ip_addr) {
            Some(addr) => addr,
            None => return Err(PingError::NoAddress),
        };

        let ping_task = ping(dest, ping_ops).boxed();
        let timeout_task = sleep(duration).boxed();
        match futures_util::future::select(ping_task, timeout_task).await {
            futures::future::Either::Left((ping_res, _)) => match ping_res {
                Ok(ping_out) => {
                    debug!(
                        "Speed test {} {:?} ping {:?} elapsed {:?}",
                        name,
                        mode,
                        ip_addr,
                        ping_out.elapsed()
                    );
                    return Ok(ping_out);
                }
                Err(_) => continue,
            },
            futures::future::Either::Right((_, _)) => {
                // timeout
                continue;
            }
        }
    }

    Err(PingError::Timeout)
}

async fn per_nameserver_lookup_ip(
    server: &NameServer,
    name: Name,
    options: &LookupIpOptions,
) -> Result<DnsResponse, LookupError> {
    assert!(options.lookup_options.record_type.is_ip_addr());

    let res = server.lookup(name.clone(), options).await;

    let ns_opts = server.options();
    let whitelist_on = ns_opts.whitelist_ip;
    let blacklist_on = ns_opts.blacklist_ip;

    let LookupIpOptions {
        whitelist_ip,
        blacklist_ip,
        ip_alias,
        ignore_ip,
        ..
    } = options;

    if !whitelist_on && !blacklist_on && ignore_ip.is_empty() && ip_alias.is_empty() {
        return res;
    }

    let ip_filter = |ip: &IpAddr| {
        // whitelist
        if whitelist_on && whitelist_ip.contains(ip) {
            return true;
        }

        if blacklist_on && blacklist_ip.contains(ip) {
            return false;
        }

        !ignore_ip.contains(ip)
    };

    match res {
        Ok(mut lookup) => {
            let query = lookup.query().clone();

            let answers = lookup.take_answers();
            let answers = {
                let mut new_ans = Vec::new();
                let mut alias_set = Vec::new(); // dedup
                for record in answers {
                    let Some(ip) = record.data().ip_addr().filter(ip_filter) else {
                        continue;
                    };
                    match ip_alias.get(&ip) {
                        None => new_ans.push(record),
                        Some(ip) if !alias_set.contains(&ip.as_ptr()) => {
                            alias_set.push(ip.as_ptr());
                            new_ans.extend(ip.iter().filter_map(|&ip| {
                                let mut record = record.clone();
                                record.set_data(ip.into());
                                match (options.record_type, ip) {
                                    (RecordType::A, IpAddr::V4(_))
                                    | (RecordType::AAAA, IpAddr::V6(_)) => Some(record),
                                    _ => {
                                        lookup.add_additional(record);
                                        None
                                    }
                                }
                            }));
                        }
                        Some(_) => continue,
                    }
                }
                new_ans
            };

            if answers.is_empty() {
                let no_records = AuthorityData::new(Box::new(query), None, true, true, None);
                return Err(ProtoErrorKind::NoRecordsFound(no_records.into()).into());
            }

            *lookup.answers_mut() = answers;
            lookup.set_valid_until_max();

            Ok(lookup)
        }
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use crate::libdns::proto::rr::rdata::opt::ClientSubnet;

    use super::*;
    use crate::{dns_conf::RuntimeConfig, third_ext::FutureJoinAllExt};

    #[test]
    fn test_edns_client_subnet() {
        async fn inner_test(i: usize) -> bool {
            // https://lite.ip2location.com/ip-address-ranges-by-country

            let servers = [
                "server https://120.53.53.53/dns-query",
                "server https://223.5.5.5/dns-query",
            ];

            let server = servers[i % servers.len()];

            let cfg = RuntimeConfig::builder().with(server).build().unwrap();

            let domain = "www.bing.com";

            let client = cfg.create_dns_client().await;

            let subnets = ["113.65.29.0/24", "103.225.87.0/24", "113.65.29.0/24"];

            let results = subnets
                .into_iter()
                .map(|subnet| {
                    client.lookup(
                        domain,
                        LookupOptions {
                            is_dnssec: false,
                            record_type: RecordType::A,
                            client_subnet: Some(ClientSubnet::from_str(subnet).unwrap()),
                        },
                    )
                })
                .join_all()
                .await
                .into_iter()
                .flatten()
                .map(|lookup| {
                    let mut ips = lookup.ip_addrs();
                    ips.sort();
                    ips
                })
                .collect::<Vec<_>>();

            let t1 = results[0].clone();
            let t2 = results[1].clone();
            let t3 = results[2].clone();
            let success = t1 == t3 && t1 != t2;
            if !success {
                println!("{t1:?}");
                println!("{t2:?}");
                println!("{t3:?}");
            }
            success
        }

        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                use futures_util::future::select_all;
                let mut success = false;
                let mut tasks = (0..10).map(|i| inner_test(i).boxed()).collect::<Vec<_>>();

                loop {
                    let (res, _idx, rest) = select_all(tasks).await;

                    if res {
                        success = res;
                        break;
                    }

                    if rest.is_empty() {
                        break;
                    }

                    tasks = rest;
                }
                assert!(success);
            });
    }

    mod fastest_response {
        use super::super::fastest_response;
        use crate::dns::{DefaultSOA as _, DnsResponse};
        use crate::dns_error::LookupError;
        use crate::libdns::proto::ProtoErrorKind;
        use crate::libdns::proto::op::{Query, ResponseCode};
        use crate::libdns::proto::rr::{Name, RData, Record, RecordType, rdata::SOA};
        use futures::{FutureExt, future::BoxFuture};
        use std::{
            net::IpAddr,
            str::FromStr,
            time::{Duration, Instant},
        };

        type Answer = Result<DnsResponse, LookupError>;

        fn query() -> Query {
            Query::query(Name::from_str("example.com.").unwrap(), RecordType::A)
        }

        fn positive() -> Answer {
            let ip: IpAddr = "93.184.215.14".parse().unwrap();
            Ok(DnsResponse::new_with_max_ttl(
                query(),
                vec![Record::from_rdata(query().name().clone(), 60, ip.into())],
            ))
        }

        fn empty(code: ResponseCode, soa: bool) -> Answer {
            let mut res = DnsResponse::new_with_max_ttl(query(), Vec::<Record>::new());
            res.set_response_code(code);
            if soa {
                res.add_authority(Record::from_rdata(
                    Name::from_str("example.com.").unwrap(),
                    900,
                    RData::SOA(SOA::default_soa()),
                ));
            }
            Ok(res)
        }

        fn error() -> Answer {
            Err(ProtoErrorKind::NoConnections.into())
        }

        fn after(ms: u64, answer: Answer) -> BoxFuture<'static, Answer> {
            async move {
                tokio::time::sleep(Duration::from_millis(ms)).await;
                answer
            }
            .boxed()
        }

        fn has_address(res: &Answer) -> bool {
            matches!(res, Ok(res) if res.answers().iter().any(|r| r.record_type() == RecordType::A))
        }

        const GRACE: Duration = Duration::from_millis(300);

        #[tokio::test]
        async fn a_fast_empty_noerror_does_not_hide_a_slower_answer() {
            let res = fastest_response(
                vec![
                    after(0, empty(ResponseCode::NoError, false)),
                    after(50, positive()),
                ],
                RecordType::A,
                GRACE,
            )
            .await;
            assert!(has_address(&res), "{res:?}");
        }

        #[tokio::test]
        async fn equal_errors_do_not_end_the_race() {
            let res = fastest_response(
                vec![
                    after(0, error()),
                    after(1, error()),
                    after(2, empty(ResponseCode::ServFail, false)),
                    after(50, positive()),
                ],
                RecordType::A,
                GRACE,
            )
            .await;
            assert!(has_address(&res), "{res:?}");
        }

        #[tokio::test]
        async fn a_negative_waits_for_an_answer_within_the_grace_period() {
            let res = fastest_response(
                vec![
                    after(0, empty(ResponseCode::NoError, true)),
                    after(50, positive()),
                ],
                RecordType::A,
                GRACE,
            )
            .await;
            assert!(has_address(&res), "{res:?}");
        }

        #[tokio::test]
        async fn a_negative_is_returned_when_the_grace_period_expires() {
            let start = Instant::now();
            let res = fastest_response(
                vec![
                    after(0, empty(ResponseCode::NXDomain, true)),
                    after(5_000, positive()),
                ],
                RecordType::A,
                Duration::from_millis(50),
            )
            .await;
            assert!(start.elapsed() < Duration::from_millis(2_000));
            let res = res.unwrap();
            assert_eq!(res.response_code(), ResponseCode::NXDomain);
            assert_eq!(res.authorities().len(), 1);
        }

        #[tokio::test]
        async fn the_best_negative_wins_when_nobody_has_addresses() {
            let res = fastest_response(
                vec![
                    after(0, empty(ResponseCode::ServFail, false)),
                    after(5, error()),
                    after(10, empty(ResponseCode::NoError, true)),
                    after(15, empty(ResponseCode::NoError, false)),
                ],
                RecordType::A,
                GRACE,
            )
            .await
            .unwrap();
            assert_eq!(res.response_code(), ResponseCode::NoError);
            assert_eq!(
                res.authorities().len(),
                1,
                "the SOA-carrying NODATA should win"
            );
        }

        #[tokio::test]
        async fn errors_only_return_an_error() {
            let res = fastest_response(
                vec![after(0, error()), after(5, error())],
                RecordType::A,
                GRACE,
            )
            .await;
            assert!(res.is_err());
        }
    }
}
