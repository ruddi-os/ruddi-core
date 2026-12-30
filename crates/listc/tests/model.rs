//! Property test: the FST matcher agrees with a naive reference model on
//! random rule sets and random queries.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

use proptest::prelude::*;
use ruddi_listc::{Blocklist, Compiler, ListKind, Verdict};

#[derive(Debug, Clone)]
struct Rule {
    list: usize,
    labels: Vec<String>,
    subtree: bool,
    allow: bool,
}

fn label() -> impl Strategy<Value = String> {
    // Small alphabet so rules and queries collide often.
    prop::sample::select(vec!["a", "b", "ab", "x-y", "com", "net", "c_d"]).prop_map(String::from)
}

fn name() -> impl Strategy<Value = Vec<String>> {
    prop::collection::vec(label(), 1..5)
}

fn rule() -> impl Strategy<Value = Rule> {
    (0usize..3, name(), any::<bool>(), prop::bool::weighted(0.2)).prop_map(
        |(list, labels, subtree, allow)| Rule {
            list,
            labels,
            subtree,
            allow: allow && subtree,
        },
    )
}

/// Reference semantics: allow beats block; exact rules match only the
/// name; subtree rules match the name and anything below it.
fn model(rules: &[Rule], query: &[String]) -> (bool, bool) {
    let covers = |r: &Rule| {
        if r.subtree {
            query.len() >= r.labels.len() && query[query.len() - r.labels.len()..] == r.labels[..]
        } else {
            query == r.labels.as_slice()
        }
    };
    let blocked = rules.iter().any(|r| !r.allow && covers(r));
    let allowed = rules.iter().any(|r| r.allow && covers(r));
    (blocked, allowed)
}

fn render(r: &Rule) -> String {
    let d = r.labels.join(".");
    match (r.subtree, r.allow) {
        (true, true) => format!("@@||{d}^"),
        (true, false) => format!("||{d}^"),
        (false, _) => format!("0.0.0.0 {d}"),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(300))]
    #[test]
    fn matches_reference_model(rules in prop::collection::vec(rule(), 0..40), queries in prop::collection::vec(name(), 1..30)) {
        let mut c = Compiler::new();
        for list in 0..3 {
            let text: String = rules.iter().filter(|r| r.list == list).map(|r| render(r) + "\n").collect();
            c.add_list(&format!("l{list}"), ListKind::Block, text.as_bytes()).unwrap();
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.rbl");
        c.write(&path, 0).unwrap();
        let bl = Blocklist::open(&path, true).unwrap();
        let all = bl.policy_all();
        for q in &queries {
            let (blocked, allowed) = model(&rules, q);
            let got = bl.verdict(&q.join("."), &all);
            let want_allowed = allowed;
            let want_blocked = blocked && !allowed;
            prop_assert_eq!(matches!(got, Verdict::Allowed { .. }), want_allowed, "query {:?} got {:?}", q, got);
            prop_assert_eq!(matches!(got, Verdict::Blocked { .. }), want_blocked, "query {:?} got {:?}", q, got);
            // explain() reports a rule exactly when the model sees one.
            prop_assert_eq!(!bl.explain(&q.join(".")).is_empty(), blocked || allowed);
        }
    }
}
