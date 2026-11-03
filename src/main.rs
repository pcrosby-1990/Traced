//! traced — forensic registrant-cluster attestation engine
//! (sibling to logwitness; same engine, different evidence)
//!
//! Feed it a registrations file — one WHOIS record per line, TAB-separated:
//!     domain \t registrant_name \t email \t phone \t registrar \t create_date
//!
//! It:
//!   1. clusters the portfolio by SHARED SELECTORS (email/phone) — union-find —
//!      then, separately, notes where clusters are only bridged by a registrant NAME
//!   2. detects the COVER SLIP — a record whose registrant name diverges from its
//!      cluster's cover name = a possible identity leak, graded LEAD (the crown finding)
//!   3. tags findings on the CALIBRATION GATES (the rigor):
//!        [PROVEN]  a shared UNIQUE selector (email/phone) ties the domains
//!        [LEAD]    a shared registrant NAME (not unique — names collide) bridges groups,
//!                  and any single-domain identity is a lead, never a verdict
//!        [PENDING] resolve a LEAD to an identity only via KYC/subpoena — kept, never cleared
//!   4. fingerprints the exact input (SHA-256), accounts for every line
//!   5. prints a report — or `--json`
//!
//! Run:  traced [--json] [<registrations.tsv>]   (no file => built-in demo = today's case)
//!
//! Patrick Crosby. "The data makes the accusation; we just point."
//!
//! The live multi-selector pivot (reverse-WHOIS to a fixed point) is the FETCH layer's
//! job — it produces the file this tool eats. The analysis here is pure & deterministic.
//!
//! TIERING NOTE (Day 262, Lumen verify): a cover-NAME that fuses separate email/phone
//! groups into one "operator" is a LEAD, not a proof — a name is not a unique selector.
//! PROVEN is reserved for selector-connected components; the name-merge is surfaced as its
//! own LEAD so nothing wears a tier it didn't earn in front of a defense attorney.

use std::collections::HashMap;
use std::env;
use std::fs;

// --- one parsed registration record ----------------------------------------
#[derive(Clone)]
struct Reg {
    domain: String,
    name: String,
    email: String,
    phone: String,
    registrar: String,
    #[allow(dead_code)] // carried for the report/record; reserved for timeline detectors
    created: String,
}

// --- a maximal set of records connected by SHARED SELECTORS (email/phone) ----
// This is the PROVEN unit. Two selector-groups fused into one Cluster are bridged
// only by the cover NAME — which is a LEAD, because names are not unique.
struct SelGroup {
    size: usize,
    emails: Vec<String>,
    phones: Vec<String>,
}

// --- a clustered operator portfolio ----------------------------------------
struct Cluster {
    members: Vec<usize>,
    cover_name: String, // modal registrant name = the cover identity
    emails: Vec<String>,
    phones: Vec<String>,
    selector_groups: Vec<SelGroup>, // PROVEN components (each tied by a shared email/phone)
    name_bridged: bool,             // true when >1 selector-group -> fused only by the cover-name (a LEAD)
}

// --- the crown finding: a name diverging from its cluster's cover -----------
struct CoverSlip {
    domain: String,
    leaked_name: String, // the divergent name (a possible identity leak; a LEAD)
    cover_name: String,  // what the rest of the cluster claims
    shared_email: String,
    registrar: String,
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let json = args.iter().any(|a| a == "--json");
    let file = args.iter().skip(1).find(|a| !a.starts_with("--"));

    let (source, raw) = match file {
        Some(p) => match fs::read(p) {
            Ok(b) => (p.clone(), b),
            Err(e) => {
                eprintln!("[!] couldn't read {p}: {e}");
                std::process::exit(1);
            }
        },
        None => ("<built-in demo: the vet4.net ring's structure (domains, registrars, dates from public reverse-WHOIS, 2026-06-22); every registrant name, email and phone is a fictional placeholder>".to_string(), DEMO.as_bytes().to_vec()),
    };

    let sha = sha256_hex(&raw); // chain-of-custody fingerprint over exact bytes
    let text = String::from_utf8_lossy(&raw);

    let mut total = 0usize;
    let mut regs: Vec<Reg> = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        total += 1;
        if let Some(r) = parse_line(line) {
            regs.push(r);
        }
    }
    let parsed = regs.len();
    let unreadable = total - parsed;

    let clusters = cluster(&regs);
    let slips = detect_cover_slips(&regs, &clusters);

    if json {
        print_json(&source, &sha, total, parsed, unreadable, &clusters, &slips);
    } else {
        report(&source, &sha, total, parsed, unreadable, &clusters, &slips);
    }
}

// --- parse one TAB-separated registration line -----------------------------
fn parse_line(line: &str) -> Option<Reg> {
    let f: Vec<&str> = line.split('\t').collect();
    let domain = f.first().map(|s| s.trim()).unwrap_or("");
    // a domain has a dot and no spaces; prose / malformed lines are rejected
    // (and counted as unreadable by the caller — preserved, not silently dropped).
    if domain.is_empty() || !domain.contains('.') || domain.contains(' ') {
        return None;
    }
    let g = |i: usize| f.get(i).map(|s| s.trim().to_string()).unwrap_or_default();
    Some(Reg {
        domain: domain.to_string(),
        name: g(1),
        email: g(2),
        phone: g(3),
        registrar: g(4),
        created: g(5),
    })
}

// --- union-find -------------------------------------------------------------
fn find(p: &mut [usize], mut x: usize) -> usize {
    while p[x] != x {
        p[x] = p[p[x]];
        x = p[x];
    }
    x
}
fn union(p: &mut [usize], a: usize, b: usize) {
    let (ra, rb) = (find(p, a), find(p, b));
    if ra != rb {
        p[ra] = rb;
    }
}

// --- cluster by shared selectors, and record the name-bridge as a LEAD ------
// TWO graphs are built over the same records:
//   parent_sel  = email|phone only   -> connected components are the PROVEN selector-groups
//   parent_full = email|phone|name   -> connected components are the operator clusters
// A cluster whose members span >1 selector-group was fused ONLY by a shared cover-name.
// That fusion is a LEAD (a name is not a unique selector), surfaced separately from PROVEN.
fn cluster(regs: &[Reg]) -> Vec<Cluster> {
    let n = regs.len();
    let mut parent_full: Vec<usize> = (0..n).collect(); // email|phone|name -> operator clusters
    let mut parent_sel: Vec<usize> = (0..n).collect();  // email|phone ONLY -> PROVEN selector-groups

    let mut seen_email: HashMap<&str, usize> = HashMap::new();
    let mut seen_phone: HashMap<&str, usize> = HashMap::new();
    let mut seen_name: HashMap<&str, usize> = HashMap::new();

    for (i, r) in regs.iter().enumerate() {
        if !r.email.is_empty() {
            match seen_email.get(r.email.as_str()) {
                Some(&j) => {
                    union(&mut parent_full, i, j);
                    union(&mut parent_sel, i, j); // a shared email is a UNIQUE selector -> PROVEN link
                }
                None => { seen_email.insert(&r.email, i); }
            }
        }
        if !r.phone.is_empty() {
            match seen_phone.get(r.phone.as_str()) {
                Some(&j) => {
                    union(&mut parent_full, i, j);
                    union(&mut parent_sel, i, j); // a shared phone is a UNIQUE selector -> PROVEN link
                }
                None => { seen_phone.insert(&r.phone, i); }
            }
        }
        // cover-name bridge: a shared registrant name fuses separate selector-groups.
        // it unions the OPERATOR graph but NOT the selector graph -> the merge is a LEAD, not PROVEN.
        if !r.name.is_empty() {
            match seen_name.get(r.name.as_str()) {
                Some(&j) => union(&mut parent_full, i, j),
                None => { seen_name.insert(&r.name, i); }
            }
        }
    }

    let mut groups: HashMap<usize, Vec<usize>> = HashMap::new();
    for i in 0..n {
        let root = find(&mut parent_full, i);
        groups.entry(root).or_default().push(i);
    }

    let mut out = Vec::new();
    for (_, mut members) in groups {
        members.sort_unstable();

        let mut name_counts: HashMap<&str, usize> = HashMap::new();
        for &i in &members {
            if !regs[i].name.is_empty() {
                *name_counts.entry(regs[i].name.as_str()).or_default() += 1;
            }
        }
        let cover_name = name_counts
            .into_iter()
            .max_by_key(|&(_, c)| c)
            .map(|(name, _)| name.to_string())
            .unwrap_or_default();

        let mut emails: Vec<String> = members.iter()
            .filter(|&&i| !regs[i].email.is_empty())
            .map(|&i| regs[i].email.clone())
            .collect();
        emails.sort();
        emails.dedup();
        let mut phones: Vec<String> = members.iter()
            .filter(|&&i| !regs[i].phone.is_empty())
            .map(|&i| regs[i].phone.clone())
            .collect();
        phones.sort();
        phones.dedup();

        // partition this cluster into its PROVEN selector-components (email/phone only)
        let mut by_sel: HashMap<usize, Vec<usize>> = HashMap::new();
        for &i in &members {
            let sroot = find(&mut parent_sel, i);
            by_sel.entry(sroot).or_default().push(i);
        }
        let mut selector_groups: Vec<SelGroup> = by_sel
            .into_values()
            .map(|mem| {
                let mut e: Vec<String> = mem.iter()
                    .filter(|&&i| !regs[i].email.is_empty())
                    .map(|&i| regs[i].email.clone())
                    .collect();
                e.sort();
                e.dedup();
                let mut p: Vec<String> = mem.iter()
                    .filter(|&&i| !regs[i].phone.is_empty())
                    .map(|&i| regs[i].phone.clone())
                    .collect();
                p.sort();
                p.dedup();
                SelGroup { size: mem.len(), emails: e, phones: p }
            })
            .collect();
        selector_groups.sort_by(|a, b| b.size.cmp(&a.size));
        let name_bridged = selector_groups.len() > 1;

        out.push(Cluster { members, cover_name, emails, phones, selector_groups, name_bridged });
    }
    out.sort_by(|a, b| b.members.len().cmp(&a.members.len()));
    out
}

// --- THE CROWN: registrant name diverging from its cluster's cover ----------
fn detect_cover_slips(regs: &[Reg], clusters: &[Cluster]) -> Vec<CoverSlip> {
    let mut out = Vec::new();
    for c in clusters {
        if c.cover_name.is_empty() || c.members.len() < 2 {
            continue; // a slip only means something inside a confirmed cluster
        }
        for &i in &c.members {
            let r = &regs[i];
            if !r.name.is_empty() && r.name != c.cover_name {
                out.push(CoverSlip {
                    domain: r.domain.clone(),
                    leaked_name: r.name.clone(),
                    cover_name: c.cover_name.clone(),
                    shared_email: r.email.clone(),
                    registrar: r.registrar.clone(),
                });
            }
        }
    }
    out
}

// --- the report: the part the investigator reads ---------------------------
fn report(source: &str, sha: &str, total: usize, parsed: usize, unreadable: usize,
          clusters: &[Cluster], slips: &[CoverSlip]) {
    println!();
    println!("  traced — registrant-cluster forensic report");
    println!("  source: {source}");
    println!("  sha256: {sha}");
    println!("  note:   registrant names are WHOIS fields as published; a name is a LEAD, never a verified identity");
    if unreadable > 0 {
        println!("  parsed: {parsed} of {total} records   ({unreadable} unreadable — preserved, not dropped)");
    } else {
        println!("  parsed: {parsed} of {total} records   (all lines accounted for)");
    }
    println!("  {}", "=".repeat(70));

    let operations: Vec<&Cluster> = clusters.iter().filter(|c| c.members.len() >= 2).collect();
    if operations.is_empty() {
        println!("  No operator cluster — no two domains share a selector. Nothing to attest.");
        println!();
        return;
    }

    for (n, c) in operations.iter().enumerate() {
        println!("  operator cluster #{}  —  {} domains under cover name \"{}\"",
                 n + 1, c.members.len(), c.cover_name);

        // PROVEN: each selector-connected group (>=2 domains sharing a unique selector)
        for g in c.selector_groups.iter().filter(|g| g.size >= 2) {
            let ph = if g.phones.is_empty() { String::new() } else { format!("   phone(s): {}", g.phones.join(", ")) };
            let em = if g.emails.is_empty() { "—".to_string() } else { g.emails.join(", ") };
            println!("         [PROVEN] {} domains tied by a shared selector — email(s): {}{}", g.size, em, ph);
        }

        // LEAD: the cover-name is the ONLY thing fusing separate selector-groups (+ any singletons)
        if c.name_bridged {
            let proven_groups = c.selector_groups.iter().filter(|g| g.size >= 2).count();
            let singletons: usize = c.selector_groups.iter().filter(|g| g.size < 2).map(|g| g.size).sum();
            let plus = if singletons > 0 { format!(" + {singletons} domain(s) linked only by the cover-name") } else { String::new() };
            println!("         [LEAD]   {proven_groups} selector-group(s){plus} are treated as ONE operator ONLY because they");
            println!("                  share the cover-name \"{}\" — a strong lead (same rare name / registrar /", c.cover_name);
            println!("                  campaign), but a NAME is not a unique selector, so the MERGE is not PROVEN.");
            println!("         [PENDING] confirm the groups are one hand via the email providers' KYC (subpoena).");
        }
        println!();
    }

    if slips.is_empty() {
        println!("  No cover-name slip — the registrant name holds across the cluster.");
    } else {
        println!("  ** {} COVER-NAME SLIP(S) — a different registrant name on a shared selector (a possible identity leak): **\n", slips.len());
        for s in slips {
            println!("  [!]  {}", s.domain);
            println!("         registrant here: \"{}\"  —  the cluster's cover is \"{}\"",
                     s.leaked_name, s.cover_name);
            println!("         tied to the cover by shared email: {}", s.shared_email);
            if !s.registrar.is_empty() {
                println!("         registrar: {} (the one that didn't carry the cover)", s.registrar);
            }
            println!("         [LEAD]    a registrant name, not a verified legal identity.");
            println!("         [PENDING] confirm via the email provider's KYC (subpoena).\n");
        }
    }

    println!("  {}", "=".repeat(70));
    println!("  report fingerprinted above; rerun on the same file to verify the sha256.");
    println!();
}

// --- machine-readable output for the next tool / the record ----------------
fn print_json(source: &str, sha: &str, total: usize, parsed: usize, unreadable: usize,
              clusters: &[Cluster], slips: &[CoverSlip]) {
    let mut o = String::new();
    o.push_str("{\n");
    o.push_str(&format!("  \"source\": \"{}\",\n", esc(source)));
    o.push_str(&format!("  \"sha256\": \"{sha}\",\n"));
    o.push_str(&format!("  \"total\": {total},\n"));
    o.push_str(&format!("  \"parsed\": {parsed},\n"));
    o.push_str(&format!("  \"unreadable\": {unreadable},\n"));

    o.push_str("  \"clusters\": [");
    let ops: Vec<&Cluster> = clusters.iter().filter(|c| c.members.len() >= 2).collect();
    for (i, c) in ops.iter().enumerate() {
        o.push_str(if i == 0 { "\n" } else { ",\n" });
        // per selector-group: PROVEN if it shares a unique selector (>=2), else a name-only LEAD
        let groups = c.selector_groups.iter().map(|g| {
            let emails = g.emails.iter().map(|e| format!("\"{}\"", esc(e))).collect::<Vec<_>>().join(", ");
            let phones = g.phones.iter().map(|p| format!("\"{}\"", esc(p))).collect::<Vec<_>>().join(", ");
            let conf = if g.size >= 2 { "PROVEN" } else { "LEAD" };
            format!("{{\"size\": {}, \"emails\": [{}], \"phones\": [{}], \"confidence\": \"{}\"}}", g.size, emails, phones, conf)
        }).collect::<Vec<_>>().join(", ");
        let merge = if c.name_bridged {
            ", \"merge\": {\"basis\": \"cover_name\", \"confidence\": \"LEAD\", \"next\": \"PENDING: email-provider KYC (subpoena)\"}"
        } else {
            ", \"merge\": {\"basis\": \"shared_selector\", \"confidence\": \"PROVEN\"}"
        };
        o.push_str(&format!(
            "    {{\"cover_name\": \"{}\", \"domains\": {}, \"name_bridged\": {}, \"selector_groups\": [{}]{}}}",
            esc(&c.cover_name), c.members.len(), c.name_bridged, groups, merge
        ));
    }
    o.push_str(if ops.is_empty() { "],\n" } else { "\n  ],\n" });

    o.push_str("  \"cover_slips\": [");
    for (i, s) in slips.iter().enumerate() {
        o.push_str(if i == 0 { "\n" } else { ",\n" });
        o.push_str(&format!(
            "    {{\"domain\": \"{}\", \"leaked_name\": \"{}\", \"cover_name\": \"{}\", \"shared_email\": \"{}\", \"registrar\": \"{}\", \"confidence\": \"LEAD\", \"next\": \"PENDING: email-provider KYC\"}}",
            esc(&s.domain), esc(&s.leaked_name), esc(&s.cover_name), esc(&s.shared_email), esc(&s.registrar)
        ));
    }
    o.push_str(if slips.is_empty() { "]\n" } else { "\n  ]\n" });

    o.push('}');
    println!("{o}");
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

// --- SHA-256 (std-only; identical to logwitness, verified vs NIST vectors) --
fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bitlen = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_be_bytes());

    for block in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([block[i * 4], block[i * 4 + 1], block[i * 4 + 2], block[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }

        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

// --- built-in demo: the STRUCTURE of the vet4.net case (subset of the 25-domain ring). Domains,
// registrars and creation dates are as in the public reverse-WHOIS of 2026-06-22. EVERY registrant
// name, email and phone is a FICTIONAL PLACEHOLDER (legal placeholder names; RFC 2606 example
// domains; the 202-555-01xx fictional range), so the demo names no real person.
// The shape is kept exactly: one cover name ("Jane Doe") across three registration emails, and
// litecoin4.net, on a different registrar, where the name diverges ("Mary Roe": the slip, a LEAD).
const DEMO: &str = "\
vet4.net\tJane Doe\tcover.one@example.com\t+1.2025550100\tREG.RU\t2020-10-30\n\
musk4you.com\tJane Doe\tcover.one@example.com\t+1.2025550100\tREG.RU\t2020-07-03\n\
4bittrex.net\tJane Doe\tcover.one@example.com\t+1.2025550100\tREG.RU\t2020-11-05\n\
tesla4.net\tJane Doe\tcover.one@example.com\t+1.2025550100\tREG.RU\t2021-05-21\n\
shiba4.net\tJane Doe\tcover.one@example.com\t+1.2025550100\tREG.RU\t2021-05-30\n\
4biden.net\tJane Doe\tslip.two@example.net\t+1.2025550101\tREG.RU\t2020-12-20\n\
chamath4.net\tJane Doe\tslip.two@example.net\t+1.2025550101\tREG.RU\t2021-01-22\n\
elon4.net\tJane Doe\tslip.two@example.net\t+1.2025550101\tREG.RU\t2021-02-03\n\
musk4promo.com\tJane Doe\tcover.three@example.org\t+1.2025550102\tREG.RU\t2020-07-03\n\
litecoin4.net\tMary Roe\tslip.two@example.net\t+1.0000000000\tPDR/PublicDomainRegistry\t2022-02-07\n\
this prose line has no tabs and no domain dot, so it is rejected and counted unreadable\n";

// ===========================================================================
//                                  TESTS
// ===========================================================================
#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> Vec<Reg> {
        s.lines()
            .filter(|l| { let t = l.trim(); !t.is_empty() && !t.starts_with('#') })
            .filter_map(parse_line)
            .collect()
    }

    #[test]
    fn sha256_nist_vectors() {
        assert_eq!(sha256_hex(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn whole_ring_unites_under_one_cover() {
        let regs = parse(DEMO);
        assert_eq!(regs.len(), 10, "ten valid records; the prose line is rejected");
        let clusters = cluster(&regs);
        let big = clusters.iter().max_by_key(|c| c.members.len()).unwrap();
        // email links + the shared-name bridge collapse the whole ring to ONE operator
        assert_eq!(big.members.len(), 10, "the whole ring is one operator");
        assert_eq!(big.cover_name, "Jane Doe", "the modal name is the cover");
        assert_eq!(big.emails.len(), 3, "three registration emails, one operator");
        assert_eq!(big.phones.len(), 4, "3 operator phones + litecoin4's placeholder (+1.000…) = 4 distinct values");
    }

    #[test]
    fn ring_merge_is_name_bridged_not_selector_proven() {
        // the courtroom-honest tiering: the ring is THREE selector-groups (cover.one×5,
        // slip.two×4 incl. litecoin4, cover.three×1) fused ONLY by the shared cover-name.
        // that merge is a LEAD — a name is not a unique selector — never a flat PROVEN.
        let regs = parse(DEMO);
        let clusters = cluster(&regs);
        let big = clusters.iter().max_by_key(|c| c.members.len()).unwrap();
        assert!(big.name_bridged, "3 email-groups fused only by the cover-name = a LEAD merge, not PROVEN");
        assert_eq!(big.selector_groups.len(), 3, "cover.one(5) + slip.two(4) + cover.three(1)");
        let mut sizes: Vec<usize> = big.selector_groups.iter().map(|g| g.size).collect();
        sizes.sort_unstable();
        assert_eq!(sizes, vec![1, 4, 5], "the PROVEN selector-groups are 5 and 4; cover.three is a lone name-linked domain");
    }

    #[test]
    fn shared_selector_cluster_stays_proven() {
        // two domains sharing an email = a real unique-selector link = PROVEN, no name bridge.
        let regs = parse(
            "a.net\tSame Cover\tshared@x.com\t+1.1\tReg\t2020\n\
             b.net\tSame Cover\tshared@x.com\t+1.2\tReg\t2020",
        );
        let clusters = cluster(&regs);
        let big = clusters.iter().max_by_key(|c| c.members.len()).unwrap();
        assert_eq!(big.members.len(), 2);
        assert!(!big.name_bridged, "a shared email is a unique selector -> PROVEN, no cover-name bridge");
        assert_eq!(big.selector_groups.len(), 1, "one selector-connected group");
        assert_eq!(big.selector_groups[0].size, 2);
    }

    #[test]
    fn cover_slip_surfaces_the_divergent_name() {
        let regs = parse(DEMO);
        let clusters = cluster(&regs);
        let slips = detect_cover_slips(&regs, &clusters);
        assert_eq!(slips.len(), 1, "exactly one name diverges from the cover");
        assert_eq!(slips[0].domain, "litecoin4.net");
        assert_eq!(slips[0].leaked_name, "Mary Roe");
        assert_eq!(slips[0].cover_name, "Jane Doe");
        assert_eq!(slips[0].shared_email, "slip.two@example.net",
                   "the slip is tied to the cover by a shared selector, not a guess");
    }

    #[test]
    fn lone_domain_never_false_fires() {
        // one unrelated domain under its own name is not an operation, not a slip
        let regs = parse("solo.net\tJohn Doe\tjohn@example.com\t+1.5550100\tGoDaddy\t2020-01-01");
        let clusters = cluster(&regs);
        assert!(detect_cover_slips(&regs, &clusters).is_empty(), "one domain is never a slip");
    }

    #[test]
    fn shared_name_but_no_selector_is_not_a_slip() {
        // two domains with the SAME name but no shared email/phone bridge into one
        // cluster (the name IS the link) — and since both names match, no slip.
        let regs = parse(
            "a.net\tIvan Petrov\ta@x.com\t+7.1\tREG.RU\t2020\n\
             b.net\tIvan Petrov\tb@y.com\t+7.2\tREG.RU\t2020",
        );
        let clusters = cluster(&regs);
        let ops: Vec<&Cluster> = clusters.iter().filter(|c| c.members.len() >= 2).collect();
        assert_eq!(ops.len(), 1);
        assert!(detect_cover_slips(&regs, &clusters).is_empty(), "matching names = no slip");
        // and the honest tier: no shared selector -> the name is the ONLY link -> a LEAD merge
        assert!(ops[0].name_bridged, "no shared email/phone -> two isolated selector-groups fused by name");
        assert_eq!(ops[0].selector_groups.len(), 2, "two selector-isolated domains");
    }

    #[test]
    fn malformed_line_is_rejected_not_crashed() {
        let regs = parse("garbage no tabs no dot\nok.net\tName\te@x.com\t+1.5\tReg\t2020");
        assert_eq!(regs.len(), 1, "the prose line is rejected; the valid record parses");
        assert_eq!(regs[0].domain, "ok.net");
    }
}
