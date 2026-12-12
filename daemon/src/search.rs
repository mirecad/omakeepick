//! Full-text fuzzy search over the entry index.
//!
//! Every word of the query must match at least one field (title, username, URL, group path,
//! tags, or notes). A word's score is its best weighted field score; an entry's score is the
//! sum over words plus a "frecency" bonus for entries used often and recently. The query uses
//! fzf syntax: `'exact`, `^prefix`, `suffix$`, `!exclude`.
//!
//! How long a search takes goes by how much text the database has, which is the database's
//! to say. So a search can be done a part at a time ([`Searcher::score`]): the daemon gives
//! way between the parts, and a lock does not wait for a search to end.

use std::collections::HashMap;

use nucleo_matcher::pattern::{Atom, AtomKind, CaseMatching, Normalization, Pattern};
use nucleo_matcher::{Config, Matcher, Utf32Str};
use zeroize::{Zeroize, Zeroizing};

use crate::vault::IndexedEntry;

/// How often and when (Unix seconds) an entry was last used, keyed by entry UUID.
pub type Usage = HashMap<String, (u32, i64)>;

const TITLE: u32 = 4;
const USERNAME: u32 = 3;
const URL: u32 = 2;
const GROUP: u32 = 2;
const TAGS: u32 = 2;
const NOTES: u32 = 1;

/// Fuzzy matches inside long free text are mostly noise, so notes only match as substrings.
fn substring_variant(atom: &Atom) -> Atom {
    if atom.kind != AtomKind::Fuzzy {
        return atom.clone();
    }
    let needle: String = atom.needle_text().chars().collect();
    Atom::new(&needle, CaseMatching::Ignore, Normalization::Smart, AtomKind::Substring, false)
}

/// Bonus for entries used often and recently: `ln(1 + uses)` that halves every 30 days.
pub fn frecency(usage: Option<&(u32, i64)>, now: i64) -> u32 {
    let Some(&(count, last)) = usage else { return 0 };
    let age_days = (now - last).max(0) as f64 / 86_400.0;
    (f64::from(count).ln_1p() * 120.0 * 0.5f64.powf(age_days / 30.0)) as u32
}

/// Put after a text in which a substring is looked for, because of two faults in nucleo
/// 0.3.1. In a text that is not plain ASCII it does not try the last place a substring can
/// start at, so it never finds a word that the text ends with. In a text that is plain ASCII
/// it looks for some words (`24h`, `10gb`: a letter after two or more other characters)
/// without folding case and short of the end. With this after it no word is at the end, and
/// no text is plain ASCII. A query cannot contain the line feed: the daemon takes queries
/// apart at white space.
const END: &str = "\n¶";

/// `text` in lower case, with [`END`] after it if `end` says so, in a buffer that is wiped and
/// that never moves while it is filled, which would leave the beginning of the text behind in
/// freed memory: a character's lower case is never more than twice as long as the character.
fn lower_case(text: &str, end: bool) -> Zeroizing<String> {
    let mut lower = Zeroizing::new(String::with_capacity(text.len() * 2 + END.len()));
    lower.extend(text.chars().flat_map(char::to_lowercase));
    if end {
        lower.push_str(END);
    }
    lower
}

/// A query taken apart: each word as it is matched in the short fields, and as it is matched
/// in notes.
pub struct Query(Vec<(Atom, Atom)>);

impl Query {
    pub fn parse(query: &str) -> Query {
        let pattern = Pattern::parse(query, CaseMatching::Ignore, Normalization::Smart);
        Query(pattern.atoms.iter().map(|a| (a.clone(), substring_variant(a))).collect())
    }

    /// No words: the search is for what was used lately ([`recently_used`]).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// A `Searcher` is made for one search and holds no entry text after it. `buf` is where
/// nucleo wants a text that is not plain ASCII spelled out, a note as much as a title: it is
/// wiped when the `Searcher` is dropped. The matcher has scratch memory of its own, which
/// cannot be reached from here; it sees the fields that are matched fuzzily (never the notes).
pub struct Searcher {
    matcher: Matcher,
    buf: Vec<char>,
    /// The entries that matched so far, by their place in the index, with their scores.
    hits: Vec<(usize, u32)>,
}

impl Drop for Searcher {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

impl Default for Searcher {
    fn default() -> Self {
        let mut config = Config::DEFAULT;
        config.prefer_prefix = true;
        Searcher { matcher: Matcher::new(config), buf: Vec::new(), hits: Vec::new() }
    }
}

impl Searcher {
    fn score_text(&mut self, atom: &Atom, haystack: &str) -> Option<u32> {
        if haystack.is_empty() {
            return if atom.negative { Some(0) } else { None };
        }
        // nucleo folds case only for some non-ASCII letters (`Ž` stays unmatched by `z`), so
        // lowercase those haystacks first; its normalization then maps `ž` to `z`.
        let folded;
        let substring = atom.kind == AtomKind::Substring;
        let haystack = if haystack.is_ascii() && !substring {
            haystack
        } else {
            folded = lower_case(haystack, substring);
            folded.as_str()
        };
        atom.score(Utf32Str::new(haystack, &mut self.buf), &mut self.matcher).map(u32::from)
    }

    fn score_entry(&mut self, entry: &IndexedEntry, atoms: &[(Atom, Atom)]) -> Option<u32> {
        let mut total = 0;
        for (atom, notes_atom) in atoms {
            let fields = [
                (entry.title.as_str(), TITLE),
                (entry.username.as_str(), USERNAME),
                (entry.url_match.as_str(), URL),
                (&*entry.group, GROUP),
                (entry.tags.as_str(), TAGS),
            ];
            if atom.negative {
                // A negative atom scores `None` on any field containing the excluded text.
                let excluded = fields.iter().any(|(text, _)| self.score_text(atom, text).is_none())
                    || self.score_text(notes_atom, &entry.notes).is_none();
                if excluded {
                    return None;
                }
                continue;
            }
            let mut best = fields
                .iter()
                .filter_map(|&(text, weight)| self.score_text(atom, text).map(|s| s * weight))
                .max();
            if let Some(notes) = self.score_text(notes_atom, &entry.notes) {
                best = best.max(Some(notes * NOTES));
            }
            total += best?;
        }
        Some(total)
    }

    /// Makes room for the longest text in `index`, while `buf` is empty. It then never grows
    /// with a text in it, which would leave a copy of that text behind in freed memory. Call
    /// this before [`score`](Self::score).
    pub fn begin(&mut self, index: &[IndexedEntry]) {
        let longest = index
            .iter()
            .flat_map(|e| [&*e.title, &*e.username, &*e.url_match, &*e.group, &*e.tags, &**e.notes])
            .map(str::len)
            .max();
        // A text has no more characters than bytes, in lower case too; two more for `END`.
        self.buf.reserve(longest.unwrap_or(0) + 2);
    }

    /// Scores the entries of `index` from `from` on and keeps the ones that match. `enough`
    /// is asked after every entry; when it says so, this stops. Returns where to go on from:
    /// `index.len()` when all of them are done, and [`best`](Self::best) has the result.
    pub fn score(
        &mut self,
        query: &Query,
        index: &[IndexedEntry],
        from: usize,
        usage: &Usage,
        now: i64,
        mut enough: impl FnMut() -> bool,
    ) -> usize {
        for (at, entry) in index.iter().enumerate().skip(from) {
            if let Some(score) = self.score_entry(entry, &query.0) {
                self.hits.push((at, score + frecency(usage.get(&entry.uuid), now)));
            }
            if enough() {
                return at + 1;
            }
        }
        index.len()
    }

    /// The `limit` best of the entries that matched, best first, and how many matched.
    pub fn best(&mut self, index: &[IndexedEntry], limit: usize) -> (Vec<usize>, usize) {
        let mut hits = std::mem::take(&mut self.hits);
        // Ties go to the shorter (more specific) title; `index` is sorted by title, so the
        // stable sort keeps remaining ties alphabetical.
        hits.sort_by(|a, b| b.1.cmp(&a.1).then(index[a.0].title.len().cmp(&index[b.0].title.len())));
        let total = hits.len();
        (hits.into_iter().take(limit).map(|(i, _)| i).collect(), total)
    }

    /// The whole of a search in one go. Returns indices into `index`, best first, and the
    /// number of matches before `limit`.
    pub fn search(
        &mut self,
        index: &[IndexedEntry],
        query: &str,
        usage: &Usage,
        limit: usize,
        recent: usize,
        now: i64,
    ) -> (Vec<usize>, usize) {
        let query = Query::parse(query);
        if query.is_empty() {
            return recently_used(index, &[], usage, limit, recent, now);
        }
        self.begin(index);
        self.score(&query, index, 0, usage, now, || false);
        self.buf.zeroize();
        self.best(index, limit)
    }
}

/// The entries of `index` that were used: what a search for nothing shows. First the ones in
/// `session` (used since the unlock, the latest first) in that order, then the others used
/// most and latest first. Returns at most `recent` (and `limit`) of them and how many there
/// are.
pub fn recently_used(
    index: &[IndexedEntry],
    session: &[String],
    usage: &Usage,
    limit: usize,
    recent: usize,
    now: i64,
) -> (Vec<usize>, usize) {
    let latest: HashMap<&str, usize> =
        session.iter().enumerate().rev().map(|(rank, uuid)| (uuid.as_str(), rank)).collect();
    let mut first: Vec<(usize, usize)> = Vec::new();
    let mut used: Vec<(usize, u32, i64)> = Vec::new();
    for (i, e) in index.iter().enumerate() {
        if let Some(&rank) = latest.get(e.uuid.as_str()) {
            first.push((rank, i));
        } else if let Some(u) = usage.get(&e.uuid) {
            used.push((i, frecency(Some(u), now), u.1));
        }
    }
    first.sort_unstable();
    used.sort_by(|a, b| b.1.cmp(&a.1).then(b.2.cmp(&a.2)));
    let total = first.len() + used.len();
    let hits = first.into_iter().map(|(_, i)| i).chain(used.into_iter().map(|(i, ..)| i));
    (hits.take(recent.min(limit)).collect(), total)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(title: &str, username: &str, url: &str, group: &str, notes: &str) -> IndexedEntry {
        IndexedEntry {
            id: keepass::db::EntryId::new(),
            uuid: title.to_string(),
            title: title.into(),
            username: username.into(),
            url: url.into(),
            url_match: url.into(),
            group: group.into(),
            tags: String::new(),
            notes: zeroize::Zeroizing::new(notes.to_string()),
            has_password: true,
            has_totp: false,
            autotype: true,
        }
    }

    fn index() -> Vec<IndexedEntry> {
        let mut v = vec![
            entry("GitHub", "madev", "github.com/login", "Personal/Dev", ""),
            entry("GitLab work", "m.adamec", "gitlab.example.com", "Work", ""),
            entry("Gitea home server", "admin", "gitea.lan:3000", "Homelab", ""),
            entry("Jira", "madev@work", "", "Work", "Ask IT for the recovery codes."),
            entry("Kancelária Žilina", "recepcia", "", "Work", ""),
            entry("Bank", "1234567", "ib.bank.sk", "Personal", ""),
        ];
        v.sort_by_key(|e| e.title.to_lowercase());
        v
    }

    fn titles(query: &str, usage: &Usage) -> Vec<String> {
        let index = index();
        let (hits, _) = Searcher::default().search(&index, query, usage, 50, 8, 1_000_000);
        hits.into_iter().map(|i| index[i].title.clone()).collect()
    }

    fn recent(session: &[&str], usage: &Usage, recent: usize) -> Vec<String> {
        let index = index();
        let session: Vec<String> = session.iter().map(|s| s.to_string()).collect();
        let (hits, _) = recently_used(&index, &session, usage, 50, recent, 1_000_000);
        hits.into_iter().map(|i| index[i].title.clone()).collect()
    }

    /// What was used since the unlock comes first, the latest at the top, even before an
    /// entry used far more often; the rest follow by frecency, each entry once.
    #[test]
    fn entries_used_this_session_come_first() {
        let usage: Usage = [
            ("Bank".into(), (40, 1_000_000)),
            ("Jira".into(), (1, 999_000)),
            ("GitHub".into(), (3, 999_990)),
        ]
        .into_iter()
        .collect();
        assert_eq!(recent(&[], &usage, 8), ["Bank", "GitHub", "Jira"]);
        assert_eq!(recent(&["Jira"], &usage, 8), ["Jira", "Bank", "GitHub"]);
        // Never used before this session, and gone from the database: neither is a problem.
        assert_eq!(
            recent(&["Gitea home server", "gone", "Jira"], &usage, 8),
            ["Gitea home server", "Jira", "Bank", "GitHub"]
        );
        assert_eq!(recent(&["Jira", "GitHub"], &usage, 2), ["Jira", "GitHub"]);
        assert!(recent(&["Jira"], &usage, 0).is_empty());
    }

    /// A search leaves none of the texts it went through in the `Searcher`: not the note it
    /// found, and not in the room `buf` keeps for the next search either.
    #[test]
    fn nothing_of_the_texts_is_kept_after_a_search() {
        let note = "tajná poznámka: ľščťžýáíé";
        let index = vec![entry("Žilina", "", "", "", note)];
        let mut searcher = Searcher::default();
        let (hits, _) = searcher.search(&index, "poznamka", &Usage::new(), 10, 0, 0);
        assert_eq!(hits, [0]);
        assert!(searcher.buf.is_empty());
        assert!(searcher.buf.capacity() >= note.chars().count());
        // SAFETY: `Vec::zeroize` has written zeroes over all of the capacity.
        let room = searcher.buf.spare_capacity_mut();
        assert!(room.iter().all(|c| unsafe { c.as_ptr().cast::<u32>().read() } == 0));
    }

    /// The room `lower_case` takes is enough for any text, so its buffer never moves.
    #[test]
    fn lower_case_fits_in_twice_the_room() {
        for c in (0..=char::MAX as u32).filter_map(char::from_u32) {
            let lower: usize = c.to_lowercase().map(char::len_utf8).sum();
            assert!(lower <= 2 * c.len_utf8(), "{c:?}");
        }
        // The ones that grow: two bytes become three.
        let text = "İstanbul ȺȾ Žilina";
        let lower = lower_case(text, false);
        assert_eq!(lower.as_str(), "i\u{307}stanbul ⱥⱦ žilina");
        assert_eq!(lower.capacity(), text.len() * 2 + END.len());
        let ended = lower_case(text, true);
        assert_eq!(ended.as_str(), "i\u{307}stanbul ⱥⱦ žilina\n¶");
        assert_eq!(ended.capacity(), text.len() * 2 + END.len());
    }

    /// A word that a text ends with is found, in a text that is not plain ASCII as much as in
    /// one that is: in notes, where every word is looked for as a substring, and in the other
    /// fields when the query asks for one (`'word`).
    #[test]
    fn a_word_at_the_end_of_a_text_is_found() {
        let index = vec![
            entry("Kancelária Žilina", "", "", "", "kľúč je pod rohožkou"),
            entry("Office", "", "", "", "the key is under the doormat"),
        ];
        let found = |query: &str| Searcher::default().search(&index, query, &Usage::new(), 10, 0, 0).0;
        // In the notes: at the end, in the middle, a single letter that only the end has.
        assert_eq!(found("rohozkou"), [0]);
        assert_eq!(found("rohožkou"), [0]);
        assert_eq!(found("pod"), [0]);
        assert_eq!(found("doormat"), [1]);
        // In a title, as a substring.
        assert_eq!(found("'zilina"), [0]);
        assert_eq!(found("'žilina"), [0]);
        assert_eq!(found("'office"), [1]);
        // Asked for at the end, the end is still where the text ends.
        assert_eq!(found("zilina$"), [0]);
        assert_eq!(found("kancelaria$"), Vec::<usize>::new());
        // And what is not there is not found.
        assert_eq!(found("rohozkoux"), Vec::<usize>::new());

        // In plain ASCII: words with a letter after two or more other characters, at the end
        // of a text, in another case, and asked not to be there.
        let index = vec![
            entry("Open 24h", "", "", "", "open 24h"),
            entry("Shop", "", "", "", "Open 24H daily, limit 10GB per day"),
            entry("Genes", "", "", "", "my 23andMe login"),
            entry("İstanbul", "", "", "", ""),
        ];
        let found = |query: &str| {
            let mut hits = Searcher::default().search(&index, query, &Usage::new(), 10, 0, 0).0;
            hits.sort();
            hits
        };
        assert_eq!(found("24h"), [0, 1]);
        assert_eq!(found("'24h"), [0, 1]);
        assert_eq!(found("10gb"), [1]);
        assert_eq!(found("23andme"), [2]);
        assert_eq!(found("!24h"), [2, 3]);
        assert_eq!(found("'istanbul"), [3]);
    }

    #[test]
    fn title_prefix_wins() {
        let t = titles("git", &Usage::new());
        assert_eq!(t.len(), 3);
        assert_eq!(t[0], "GitHub");
        assert!(!t.contains(&"Jira".to_string()));
    }

    #[test]
    fn words_may_match_different_fields() {
        assert_eq!(titles("work git", &Usage::new()), ["GitLab work"]);
        assert_eq!(titles("madev jira", &Usage::new()), ["Jira"]);
        assert_eq!(titles("personal bank", &Usage::new()), ["Bank"]);
    }

    #[test]
    fn notes_match_only_as_substring() {
        assert_eq!(titles("recovery", &Usage::new()), ["Jira"]);
        assert!(titles("rcvry", &Usage::new()).is_empty());
    }

    #[test]
    fn ignores_case_and_diacritics() {
        assert_eq!(titles("kancelaria zilina", &Usage::new()), ["Kancelária Žilina"]);
        assert_eq!(titles("BANK", &Usage::new()), ["Bank"]);
    }

    #[test]
    fn fzf_syntax() {
        assert_eq!(titles("git !work", &Usage::new()), ["GitHub", "Gitea home server"]);
        assert_eq!(titles("'lan:3000", &Usage::new()), ["Gitea home server"]);
    }

    #[test]
    fn frecency_breaks_near_ties() {
        let mut usage = Usage::new();
        usage.insert("Gitea home server".into(), (25, 1_000_000));
        assert_eq!(titles("git", &usage)[0], "Gitea home server");
    }

    #[test]
    fn empty_query_lists_recent_entries() {
        assert!(titles("", &Usage::new()).is_empty());
        let mut usage = Usage::new();
        usage.insert("Bank".into(), (1, 1_000_000));
        usage.insert("Jira".into(), (5, 1_000_000 - 86_400));
        usage.insert("Gone".into(), (9, 1_000_000));
        assert_eq!(titles("  ", &usage), ["Jira", "Bank"]);
    }

    #[test]
    fn frecency_decays() {
        let now = 100 * 86_400;
        let fresh = frecency(Some(&(10, now)), now);
        let old = frecency(Some(&(10, now - 30 * 86_400)), now);
        assert!(fresh > 0 && (old as f64 - fresh as f64 / 2.0).abs() <= 1.0);
        assert_eq!(frecency(None, now), 0);
    }
}
