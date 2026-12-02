//! Indexed result views: no cell copies during filtering, sorting or tree traversal.
use crate::bytes::Row as _;
use crate::store::Results;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeColumns {
    pub id: usize,
    pub parent: usize,
    pub leader: Option<usize>,
    pub name: usize,
}
impl TreeColumns {
    pub const fn simple(parent: usize, name: usize) -> Self {
        Self {
            id: 0,
            parent,
            leader: None,
            name,
        }
    }
}
#[derive(Default, Debug)]
pub struct Index {
    pub filtered: Vec<usize>,
    pub visible: Vec<Line>,
    /// Lowercased query that produced `filtered`; a longer query containing
    /// it only has to re-check these rows.
    pub query: String,
}
#[derive(Debug)]
pub struct Line {
    pub row: usize,
    pub decoration: Option<(usize, usize, char)>,
}
/// A borrowed table row: the stored cells plus the single cell a tree
/// decoration replaces.
pub type Cells<'a> = (&'a [String], Option<(usize, String)>);
/// Maximum distinct entries materialized into a `FrequencyTable` to bound memory
/// allocation and UI copy/render cost on high-cardinality columns.
pub const MAX_FREQUENCY_ENTRIES: usize = 5_000;

/// One aggregated value row in a VisiData-style column Frequency Table.
#[derive(Clone, Debug, PartialEq)]
pub struct FrequencyEntry {
    pub value: String,
    pub count: usize,
    pub percent: f64,
}

/// Column frequency distribution computed directly from an indexed result view
/// without copying row cells during counting.
#[derive(Clone, Debug, PartialEq)]
pub struct FrequencyTable {
    pub column_index: usize,
    pub column_name: String,
    pub total_rows: usize,
    pub unique_values: usize,
    pub truncated: bool,
    pub entries: Vec<FrequencyEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct QueryTerm {
    negated: bool,
    column: Option<String>,
    exact: bool,
    value: String,
    raw_literal: String,
}

#[derive(Debug)]
enum CompiledTarget {
    AnySubstr(String),
    ColumnsSubstr(Vec<usize>, String),
    ColumnsExact(Vec<usize>, String),
}

#[derive(Debug)]
struct CompiledTerm {
    negated: bool,
    target: CompiledTarget,
}

/// Parse a folded or raw filter expression into AND-combined terms supporting:
/// - whitespace-separated multi-term conjunction (`ssh root`)
/// - negation prefix (`!svchost`, `!pid:4`, `!"System Idle"`)
/// - column targeting (`col:value` substring, `col:=value` exact, `col:=""` empty)
/// - double-quoted values/column names (`name:"System Idle"`, `"File Output":=ok`)
fn parse_query(input: &str) -> Vec<QueryTerm> {
    let mut terms = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        while i < chars.len() && chars.get(i).is_some_and(|c| c.is_whitespace()) {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let negated = if chars.get(i) == Some(&'!') {
            i += 1;
            true
        } else {
            false
        };
        if i >= chars.len() || chars.get(i).is_some_and(|c| c.is_whitespace()) {
            // Bare `!` while typing: ignore rather than blanking the table.
            continue;
        }

        // Read one token until unquoted whitespace, tracking the first unquoted `:`.
        let mut before_colon = String::new();
        let mut after_colon = String::new();
        let mut saw_colon = false;
        let mut saw_quote_after_colon = false;
        let mut in_quotes = false;

        while i < chars.len() {
            let Some(&ch) = chars.get(i) else {
                break;
            };
            if !in_quotes && ch.is_whitespace() {
                break;
            }
            if ch == '"' {
                in_quotes = !in_quotes;
                if saw_colon {
                    saw_quote_after_colon = true;
                }
                i += 1;
                continue;
            }
            if in_quotes
                && ch == '\\'
                && let Some(&next) = chars.get(i + 1)
                && matches!(next, '"' | '\\')
            {
                if saw_colon {
                    after_colon.push(next);
                } else {
                    before_colon.push(next);
                }
                i += 2;
                continue;
            }
            if !in_quotes && !saw_colon && ch == ':' {
                saw_colon = true;
                i += 1;
                continue;
            }
            if saw_colon {
                after_colon.push(ch);
            } else {
                before_colon.push(ch);
            }
            i += 1;
        }

        if saw_colon {
            let raw_literal = format!("{before_colon}:{after_colon}").to_lowercase();
            let col_folded = before_colon.to_lowercase();
            let (exact, val_raw) = if let Some(rest) = after_colon.strip_prefix('=') {
                (true, rest)
            } else {
                (false, after_colon.as_str())
            };
            let value = val_raw.to_lowercase();
            if col_folded.is_empty() {
                if !raw_literal.is_empty() {
                    terms.push(QueryTerm {
                        negated,
                        column: None,
                        exact: false,
                        value: raw_literal.clone(),
                        raw_literal,
                    });
                }
                continue;
            }
            // Ignore incomplete negated `col:` while the user has not typed a value yet,
            // unless `=` was explicitly written (e.g. `!path:=""` excludes empty cells).
            if negated && !exact && value.is_empty() && !saw_quote_after_colon {
                continue;
            }
            terms.push(QueryTerm {
                negated,
                column: Some(col_folded),
                exact,
                value,
                raw_literal,
            });
        } else {
            let value = before_colon.to_lowercase();
            if value.is_empty() {
                continue;
            }
            terms.push(QueryTerm {
                negated,
                column: None,
                exact: false,
                value: value.clone(),
                raw_literal: value,
            });
        }
    }
    terms
}

fn resolve_columns(columns: &[String], needle: &str) -> Vec<usize> {
    columns
        .iter()
        .enumerate()
        .filter_map(|(idx, col)| {
            let folded = col.to_lowercase();
            (folded == needle || folded.replace(' ', "_") == needle).then_some(idx)
        })
        .collect()
}

fn compile_query(columns: &[String], query: &str) -> Vec<CompiledTerm> {
    parse_query(query)
        .into_iter()
        .map(|term| {
            let target = match term.column {
                Some(col) => {
                    let matched = resolve_columns(columns, &col);
                    if matched.is_empty() {
                        // Unknown column name (e.g. `C:\Windows`, `fe80::1`, `12:34:56`):
                        // fall back to literal substring across all columns.
                        CompiledTarget::AnySubstr(term.raw_literal)
                    } else if term.exact {
                        CompiledTarget::ColumnsExact(matched, term.value)
                    } else {
                        CompiledTarget::ColumnsSubstr(matched, term.value)
                    }
                }
                None => CompiledTarget::AnySubstr(term.value),
            };
            CompiledTerm {
                negated: term.negated,
                target,
            }
        })
        .collect()
}

fn term_matches_row(row: &[String], term: &CompiledTerm) -> bool {
    let matched = match &term.target {
        CompiledTarget::AnySubstr(needle) => {
            needle.is_empty() || row.iter().any(|cell| contains_folded(cell, needle))
        }
        CompiledTarget::ColumnsSubstr(cols, needle) => {
            needle.is_empty()
                || cols
                    .iter()
                    .any(|&col| contains_folded(row.cell(col), needle))
        }
        CompiledTarget::ColumnsExact(cols, needle) => {
            cols.iter().any(|&col| eq_folded(row.cell(col), needle))
        }
    };
    if term.negated { !matched } else { matched }
}

fn term_implied_by(prev: &QueryTerm, next: &QueryTerm) -> bool {
    if prev == next {
        return true;
    }
    if prev.negated || next.negated || prev.exact {
        return false;
    }
    match (&prev.column, &next.column) {
        (None, None) | (None, Some(_)) => next.value.contains(&prev.value),
        (Some(p_col), Some(n_col)) if p_col == n_col && !next.exact => {
            next.value.contains(&prev.value) && next.raw_literal.contains(&prev.raw_literal)
        }
        _ => false,
    }
}

fn quote_filter_atom(text: &str, quote_empty: bool) -> String {
    let needs_quotes = (quote_empty && text.is_empty())
        || text
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '"' | ':' | '!'))
        || text.ends_with('\\');
    if !needs_quotes {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        if matches!(ch, '"' | '\\') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

/// Format an exact column filter clause (e.g. `PID:=4`, `Name:="System Idle"`, `!State:=LISTEN`)
/// suitable for Frequency Table drill-down or exclusion.
pub fn format_column_filter(column: &str, value: &str, negate: bool) -> String {
    let prefix = if negate { "!" } else { "" };
    let col = quote_filter_atom(column, true);
    let val = quote_filter_atom(value, true);
    format!("{prefix}{col}:={val}")
}

/// Append a filter clause to an existing query unless that exact clause is already present.
pub fn append_filter_clause(existing: &str, clause: &str) -> String {
    let existing_trimmed = existing.trim();
    if existing_trimmed.is_empty() {
        return clause.to_owned();
    }
    let existing_terms = parse_query(existing_trimmed);
    let new_terms = parse_query(clause);
    if !new_terms.is_empty() && new_terms.iter().all(|t| existing_terms.contains(t)) {
        return existing_trimmed.to_owned();
    }
    format!("{existing_trimmed} {clause}")
}

/// Rows between two cancellation checks.
const CANCEL_STRIDE: usize = 4096;
impl Index {
    pub fn build(
        result: &Results,
        query: &str,
        sort: Option<usize>,
        descending: bool,
        tree: Option<TreeColumns>,
        collapsed: &HashSet<String>,
    ) -> Self {
        Self::build_from(
            result,
            query,
            sort,
            descending,
            tree,
            collapsed,
            None,
            &|| false,
        )
        .unwrap_or_default()
    }
    /// The lowercased form `build` matches against and stores in `query`.
    pub fn fold(query: &str) -> String {
        query.to_lowercase()
    }
    /// Whether rows matching `previous` are a superset of rows matching
    /// `next`, so `next` may be filtered from `previous`'s rows alone.
    pub fn narrows(previous: &str, next: &str) -> bool {
        let prev_terms = parse_query(previous);
        if prev_terms.is_empty() {
            return true;
        }
        let next_terms = parse_query(next);
        prev_terms
            .iter()
            .all(|p| next_terms.iter().any(|n| term_implied_by(p, n)))
    }
    /// Build the index, optionally restricted to `base` (rows already known to
    /// contain a substring of `query`, in any order). Returns `None` once
    /// `cancel` reports that the caller no longer wants this view.
    #[allow(clippy::too_many_arguments)]
    pub fn build_from(
        result: &Results,
        query: &str,
        sort: Option<usize>,
        descending: bool,
        tree: Option<TreeColumns>,
        collapsed: &HashSet<String>,
        base: Option<&[usize]>,
        cancel: &dyn Fn() -> bool,
    ) -> Option<Self> {
        let query = Self::fold(query);
        let filtered = Self::filtered_rows(result, &query, sort, descending, base, cancel)?;
        let Some(tree) = tree else {
            let visible = filtered
                .iter()
                .map(|&row| Line {
                    row,
                    decoration: None,
                })
                .collect();
            return Some(Self {
                filtered,
                visible,
                query,
            });
        };
        let ids: HashSet<_> = filtered
            .iter()
            .filter_map(|&i| result.rows.get(i)?.get(tree.id).map(String::as_str))
            .collect();
        let mut children: HashMap<&str, Vec<usize>> = HashMap::new();
        let mut roots = Vec::new();
        for &i in &filtered {
            let Some(row) = result.rows.get(i) else {
                continue;
            };
            let id = row.get(tree.id).map(String::as_str).unwrap_or("");
            let pid = match tree.leader.and_then(|col| row.get(col).map(String::as_str)) {
                Some(leader) if !leader.is_empty() && leader != id => leader,
                _ => row.get(tree.parent).map(String::as_str).unwrap_or("0"),
            };
            if pid == "0" || pid == id || !ids.contains(pid) {
                roots.push(i);
            } else {
                children.entry(pid).or_default().push(i);
            }
        }
        let mut visited = HashSet::new();
        let mut visible = Vec::new();
        for root in roots.into_iter().chain(filtered.iter().copied()) {
            let mut stack = vec![(root, 0usize, false)];
            while let Some((row, depth, hidden)) = stack.pop() {
                if !visited.insert(row) {
                    continue;
                }
                let id = result.rows.get(row).map_or("", |row| row.cell(tree.id));
                let kids = children.get(id);
                let closed = collapsed.contains(id);
                if !hidden {
                    visible.push(Line {
                        row,
                        decoration: Some((
                            tree.name,
                            depth.min(64),
                            if kids.is_none() {
                                '·'
                            } else if closed {
                                '▸'
                            } else {
                                '▾'
                            },
                        )),
                    });
                }
                if let Some(kids) = kids {
                    for &child in kids.iter().rev() {
                        stack.push((child, depth + 1, hidden || closed));
                    }
                }
            }
        }
        Some(Self {
            filtered,
            visible,
            query,
        })
    }
    /// Filter and sort source rows using an already folded (or raw) query expression.
    pub(crate) fn filtered_rows(
        result: &Results,
        query: &str,
        sort: Option<usize>,
        descending: bool,
        base: Option<&[usize]>,
        cancel: &dyn Fn() -> bool,
    ) -> Option<Vec<usize>> {
        let compiled = compile_query(&result.columns, query);
        let keep = |i: usize| {
            compiled.is_empty()
                || result
                    .rows
                    .get(i)
                    .is_some_and(|row| compiled.iter().all(|term| term_matches_row(row, term)))
        };
        let mut filtered = Vec::new();
        match base {
            Some(base) => {
                for (n, &i) in base.iter().enumerate() {
                    if n % CANCEL_STRIDE == 0 && cancel() {
                        return None;
                    }
                    if keep(i) {
                        filtered.push(i);
                    }
                }
                // Restore row order so equal sort keys stay stable.
                filtered.sort_unstable();
            }
            None => {
                for i in 0..result.rows.len() {
                    if i % CANCEL_STRIDE == 0 && cancel() {
                        return None;
                    }
                    if keep(i) {
                        filtered.push(i);
                    }
                }
            }
        }
        if let Some(column) = sort {
            // Parse each key once instead of twice per comparison.
            let mut keyed: Vec<_> = filtered
                .iter()
                .map(|&i| {
                    let cell = result.rows.get(i).map_or("", |row| row.cell(column));
                    (i, sort_key(cell))
                })
                .collect();
            if cancel() {
                return None;
            }
            keyed.sort_by(|(_, a), (_, b)| {
                let order = compare_keys(a, b);
                if descending { order.reverse() } else { order }
            });
            filtered = keyed.into_iter().map(|(i, _)| i).collect();
        }
        if cancel() {
            return None;
        }
        Some(filtered)
    }
    pub fn row(&self, result: &Results, position: usize) -> Option<Vec<String>> {
        let line = self.visible.get(position)?;
        let mut row = result.rows.get(line.row)?.clone();
        if let Some((column, depth, marker)) = line.decoration
            && let Some(value) = row.get_mut(column)
        {
            *value = format!("{}{marker} {value}", "  ".repeat(depth));
        }
        Some(row)
    }
    /// Borrowed cell access for rendering. A tree row carries one decorated
    /// cell, returned separately so the caller can draw it without cloning the
    /// whole row on every frame.
    pub fn cells<'a>(&'a self, result: &'a Results, position: usize) -> Option<Cells<'a>> {
        let line = self.visible.get(position)?;
        let row = result.rows.get(line.row)?;
        let decoration = line.decoration.and_then(|(column, depth, marker)| {
            row.get(column)
                .map(|value| (column, format!("{}{marker} {value}", "  ".repeat(depth))))
        });
        Some((row.as_slice(), decoration))
    }

    /// Compute a VisiData-style descending frequency distribution for `column`
    /// over `self.filtered`, borrowing cells without copying rows while counting,
    /// capped at [`MAX_FREQUENCY_ENTRIES`] materialized entries.
    pub fn frequency_table(
        &self,
        result: &Results,
        column: usize,
        cancel: &dyn Fn() -> bool,
    ) -> Option<FrequencyTable> {
        self.frequency_table_limited(result, column, MAX_FREQUENCY_ENTRIES, cancel)
    }

    /// Compute a VisiData-style descending frequency distribution for `column`
    /// over `self.filtered`, materializing at most `limit` top entries while
    /// preserving the true `unique_values` count and setting `truncated` when
    /// distinct values exceed `limit`.
    pub fn frequency_table_limited(
        &self,
        result: &Results,
        column: usize,
        limit: usize,
        cancel: &dyn Fn() -> bool,
    ) -> Option<FrequencyTable> {
        let column_name = result.columns.get(column)?.clone();
        let mut counts: HashMap<&str, usize> = HashMap::new();
        for (n, &row_idx) in self.filtered.iter().enumerate() {
            if n % CANCEL_STRIDE == 0 && cancel() {
                return None;
            }
            let value = result.rows.get(row_idx).map_or("", |row| row.cell(column));
            *counts.entry(value).or_insert(0) += 1;
        }
        if cancel() {
            return None;
        }
        let total_rows = self.filtered.len();
        let unique_values = counts.len();
        // Precompute SortKey once per distinct value instead of re-parsing in every comparison.
        let mut keyed: Vec<(SortKey<'_>, usize)> = Vec::with_capacity(unique_values);
        for (n, (value, count)) in counts.into_iter().enumerate() {
            if n % CANCEL_STRIDE == 0 && cancel() {
                return None;
            }
            keyed.push((sort_key(value), count));
        }
        if cancel() {
            return None;
        }
        let cmp = |(key_a, cnt_a): &(SortKey<'_>, usize), (key_b, cnt_b): &(SortKey<'_>, usize)| {
            cnt_b
                .cmp(cnt_a)
                .then_with(|| compare_keys(key_a, key_b))
                .then_with(|| key_a.1.cmp(key_b.1))
        };
        let truncated = keyed.len() > limit;
        if truncated {
            if limit == 0 {
                keyed.clear();
            } else {
                keyed.select_nth_unstable_by(limit, cmp);
                keyed.truncate(limit);
                keyed.sort_unstable_by(cmp);
            }
        } else {
            keyed.sort_unstable_by(cmp);
        }
        if cancel() {
            return None;
        }
        let entries = keyed
            .into_iter()
            .map(|(key, count)| FrequencyEntry {
                value: key.1.to_owned(),
                count,
                percent: if total_rows == 0 {
                    0.0
                } else {
                    (count as f64) * 100.0 / (total_rows as f64)
                },
            })
            .collect();
        Some(FrequencyTable {
            column_index: column,
            column_name,
            total_rows,
            unique_values,
            truncated,
            entries,
        })
    }
}

fn eq_folded(cell: &str, needle: &str) -> bool {
    if needle.is_ascii() && cell.is_ascii() {
        cell.eq_ignore_ascii_case(needle)
    } else {
        cell.to_lowercase() == needle
    }
}
/// Case-insensitive substring test against an already folded needle, without
/// allocating for ASCII cells (the common case for addresses, PIDs and names).
fn contains_folded(cell: &str, needle: &str) -> bool {
    if needle.is_ascii() && cell.is_ascii() {
        let (hay, needle) = (cell.as_bytes(), needle.as_bytes());
        let Some((&first, rest)) = needle.split_first() else {
            return true;
        };
        if hay.len() < needle.len() {
            return false;
        }
        let last = hay.len() - needle.len();
        let mut from = 0;
        while from <= last {
            let window = hay.get(from..=last).unwrap_or_default();
            let Some(offset) = memchr::memchr2(first, first.to_ascii_uppercase(), window) else {
                return false;
            };
            let at = from + offset;
            if hay
                .get(at + 1..at + needle.len())
                .is_some_and(|tail| tail.eq_ignore_ascii_case(rest))
            {
                return true;
            }
            from = at + 1;
        }
        return false;
    }
    cell.to_lowercase().contains(needle)
}
type SortKey<'a> = (Option<u64>, &'a str);
fn sort_key(v: &str) -> SortKey<'_> {
    let number = v.strip_prefix("0x").map_or_else(
        || v.parse::<u64>().ok(),
        |v| u64::from_str_radix(v, 16).ok(),
    );
    (number, v)
}
fn compare_keys(a: &SortKey<'_>, b: &SortKey<'_>) -> std::cmp::Ordering {
    match (a.0, b.0) {
        (Some(a), Some(b)) => a.cmp(&b),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        _ => a.1.cmp(b.1),
    }
}
pub fn compare(a: &str, b: &str) -> std::cmp::Ordering {
    compare_keys(&sort_key(a), &sort_key(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn results<const N: usize>(rows: &[[&str; N]]) -> Results {
        Results {
            plugin: "test".into(),
            columns: vec!["PID".into(), "PPID".into(), "Name".into()],
            rows: rows
                .iter()
                .map(|row| row.iter().map(|cell| (*cell).to_owned()).collect())
                .collect(),
            complete: true,
            diagnostics: vec![],
            banner: String::new(),
            symbol: String::new(),
            page_table: 0,
            historical: false,
            system: String::new(),
            kernel_identity: serde_json::Value::Null,
        }
    }
    fn names(index: &Index, result: &Results) -> Vec<String> {
        (0..index.visible.len())
            .filter_map(|i| index.row(result, i)?.get(2).cloned())
            .collect()
    }

    #[test]
    fn numbers_sort_by_value_hex_or_decimal_and_before_text() {
        use std::cmp::Ordering::*;
        assert_eq!(compare("9", "10"), Less);
        assert_eq!(compare("0x10", "15"), Greater);
        assert_eq!(compare("0xff", "255"), Equal);
        assert_eq!(compare("7", "seven"), Less);
        assert_eq!(compare("b", "a"), Greater);
        // A bare `0x` is not a number and sorts as text.
        assert_eq!(compare("0x", "1"), Greater);
    }

    #[test]
    fn filter_is_case_insensitive_over_every_cell_and_sort_is_stable() {
        let result = results(&[
            ["10", "1", "Bash"],
            ["2", "1", "sshd"],
            ["0x9", "1", "BASH"],
        ]);
        let none = HashSet::new();
        let index = Index::build(&result, "bash", None, false, None, &none);
        assert_eq!(index.filtered, vec![0, 2]);
        let index = Index::build(&result, "", Some(0), false, None, &none);
        assert_eq!(names(&index, &result), ["sshd", "BASH", "Bash"]);
        let index = Index::build(&result, "", Some(0), true, None, &none);
        assert_eq!(names(&index, &result), ["Bash", "BASH", "sshd"]);
        // Equal keys keep their original order in both directions.
        let tied = results(&[["1", "0", "a"], ["1", "0", "b"]]);
        for descending in [false, true] {
            let index = Index::build(&tied, "", Some(0), descending, None, &none);
            assert_eq!(names(&index, &tied), ["a", "b"]);
        }
    }

    #[test]
    fn folded_match_agrees_with_lowercase_contains() {
        let cells = [
            "Bash",
            "sSHd",
            "0xFFFF8880",
            "ĞÜÇ-bash",
            "",
            "ab",
            "aab",
            "K",
        ];
        let needles = ["", "bash", "ssh", "ff88", "ğü", "aab", "ab", "b", "x", "k"];
        for cell in cells {
            for needle in needles {
                assert_eq!(
                    contains_folded(cell, needle),
                    cell.to_lowercase().contains(needle),
                    "{cell:?} / {needle:?}"
                );
            }
        }
    }

    #[test]
    fn narrowing_and_cancellation_match_a_full_build() {
        let result = results(&[
            ["10", "1", "Bash"],
            ["2", "1", "sshd"],
            ["0x9", "1", "BASH"],
            ["3", "1", "bashd"],
        ]);
        let none = HashSet::new();
        let wide = Index::build(&result, "BA", Some(0), true, None, &none);
        assert!(Index::narrows(&wide.query, "bash"));
        assert!(!Index::narrows("bash", "ba"));
        let narrowed = Index::build_from(
            &result,
            "bash",
            Some(0),
            true,
            None,
            &none,
            Some(&wide.filtered),
            &|| false,
        )
        .unwrap();
        let full = Index::build(&result, "bash", Some(0), true, None, &none);
        assert_eq!(narrowed.filtered, full.filtered);
        assert_eq!(narrowed.query, "bash");
        assert!(Index::build_from(&result, "", None, false, None, &none, None, &|| true).is_none());
    }

    #[test]
    fn tree_nests_children_marks_collapse_and_keeps_orphans_and_cycles() {
        let result = results(&[
            ["1", "0", "init"],
            ["2", "1", "child"],
            ["3", "2", "grandchild"],
            ["4", "99", "orphan"],
            ["5", "6", "loop-a"],
            ["6", "5", "loop-b"],
        ]);
        let none = HashSet::new();
        let cols = Some(TreeColumns::simple(1, 2));
        let index = Index::build(&result, "", None, false, cols, &none);
        assert_eq!(
            names(&index, &result),
            [
                "▾ init",
                "  ▾ child",
                "    · grandchild",
                "· orphan",
                "▾ loop-a",
                // Its child `loop-a` is already shown, so the cycle ends here
                // with an expandable marker and no repeated row.
                "  ▾ loop-b"
            ]
        );
        // Collapsing hides descendants but keeps the collapsed row.
        let collapsed = HashSet::from(["2".to_owned()]);
        let index = Index::build(&result, "", None, false, cols, &collapsed);
        assert_eq!(
            names(&index, &result).get(..3),
            Some(
                &[
                    "▾ init".to_owned(),
                    "  ▸ child".to_owned(),
                    "· orphan".to_owned()
                ][..]
            )
        );
        // Borrowed cells carry the same decoration as the cloned row.
        let (cells, decoration) = index.cells(&result, 1).unwrap();
        assert_eq!(cells.get(2).map(String::as_str), Some("child"));
        assert_eq!(decoration, Some((2, "  ▸ child".to_owned())));
        // A filtered-out parent turns its child into a root.
        let index = Index::build(&result, "grand", None, false, cols, &none);
        assert_eq!(names(&index, &result), ["· grandchild"]);

        // LinuxPsTree uses TID (col 2), PPID (col 3), leader PID (col 1), COMM (col 4).
        let linux_tree = results(&[
            ["0x1", "1", "1", "0", "init"],
            ["0x2", "10", "10", "1", "sshd"],
            ["0x3", "10", "11", "1", "{worker}"],
        ]);
        let linux_cols = crate::plugin::Plugin::LinuxPstree.tree_columns();
        let index = Index::build(&linux_tree, "", None, false, linux_cols, &none);
        assert_eq!(
            (0..index.visible.len())
                .map(|i| index.row(&linux_tree, i).unwrap()[4].clone())
                .collect::<Vec<_>>(),
            ["▾ init", "  ▾ sshd", "    · {worker}"]
        );
        let collapsed = HashSet::from(["10".to_owned()]);
        let index = Index::build(&linux_tree, "", None, false, linux_cols, &collapsed);
        assert_eq!(
            (0..index.visible.len())
                .map(|i| index.row(&linux_tree, i).unwrap()[4].clone())
                .collect::<Vec<_>>(),
            ["▾ init", "  ▸ sshd"]
        );
    }

    #[test]
    fn compound_filter_supports_negation_multi_term_column_and_fallback() {
        let mut result = results(&[
            ["4", "0", "System"],
            ["40", "4", "svchost.exe"],
            ["104", "40", "sshd"],
            ["200", "40", "C:\\Windows\\System32\\cmd.exe"],
            ["300", "40", ""],
        ]);
        result.columns = vec!["PID".into(), "PPID".into(), "Name".into()];
        let none = HashSet::new();

        // Negation
        let idx = Index::build(&result, "!svchost", None, false, None, &none);
        assert_eq!(idx.filtered, vec![0, 2, 3, 4]);

        // Multi-term AND + negation
        let idx = Index::build(&result, "40 !cmd !sshd", None, false, None, &none);
        assert_eq!(idx.filtered, vec![1, 4]);

        // Column substring vs exact match
        let idx = Index::build(&result, "pid:4", None, false, None, &none);
        assert_eq!(idx.filtered, vec![0, 1, 2]);
        let idx = Index::build(&result, "pid:=4", None, false, None, &none);
        assert_eq!(idx.filtered, vec![0]);

        // Negated column exact match
        let idx = Index::build(&result, "ppid:=40 !name:=sshd", None, false, None, &none);
        assert_eq!(idx.filtered, vec![3, 4]);

        // Empty value exact match & negated empty value
        let idx = Index::build(&result, "name:=\"\"", None, false, None, &none);
        assert_eq!(idx.filtered, vec![4]);
        let idx = Index::build(&result, "!name:=\"\"", None, false, None, &none);
        assert_eq!(idx.filtered, vec![0, 1, 2, 3]);

        // Windows drive path with `:` falls back to literal substring across columns
        let idx = Index::build(&result, "C:\\Windows\\System32", None, false, None, &none);
        assert_eq!(idx.filtered, vec![3]);

        // Incomplete `!` while typing does not blank the table
        let idx = Index::build(&result, "!", None, false, None, &none);
        assert_eq!(idx.filtered.len(), 5);
    }

    #[test]
    fn narrowing_is_sound_for_negation_exact_and_column_clauses() {
        assert!(Index::narrows("", "!svchost"));
        assert!(Index::narrows("pid:4", "pid:40"));
        assert!(Index::narrows("pid:4", "pid:4 name:ssh"));
        assert!(Index::narrows("!svchost", "!svchost sshd"));
        assert!(Index::narrows("pid:=4", "pid:=4 !other"));
        // Negated substring extension is NOT a subset!
        assert!(!Index::narrows("!foo", "!foobar"));
        // Exact match change is NOT a subset!
        assert!(!Index::narrows("pid:=4", "pid:=40"));
        // Bare word `pid` does NOT imply `pid:4` (could match another column)
        assert!(!Index::narrows("pid", "pid:4"));
        // Non-column colon fallback with `=` is NOT a subset of without `=`
        assert!(!Index::narrows("foo:bar", "foo:=bar"));
    }

    #[test]
    fn frequency_table_aggregates_counts_percentages_sorting_and_drilldown_roundtrip() {
        let mut result = results(&[
            ["1", "0", "svchost.exe"],
            ["2", "1", "svchost.exe"],
            ["3", "1", "svchost.exe"],
            ["4", "1", "System Idle"],
            ["5", "1", "System Idle"],
            ["6", "1", ""],
            ["7", "1", "C:\\Windows\\cmd.exe"],
        ]);
        result.columns = vec!["PID".into(), "PPID".into(), "Process Name".into()];
        let none = HashSet::new();
        let index = Index::build(&result, "", None, false, None, &none);
        let freq = index.frequency_table(&result, 2, &|| false).unwrap();

        assert_eq!(freq.column_index, 2);
        assert_eq!(freq.column_name, "Process Name");
        assert_eq!(freq.total_rows, 7);
        assert_eq!(freq.unique_values, 4);
        assert_eq!(freq.entries[0].value, "svchost.exe");
        assert_eq!(freq.entries[0].count, 3);
        assert!((freq.entries[0].percent - (300.0 / 7.0)).abs() < 1e-6);
        assert_eq!(freq.entries[1].value, "System Idle");
        assert_eq!(freq.entries[1].count, 2);

        // Round-trip every entry via format_column_filter -> Index::build
        for entry in &freq.entries {
            let clause = format_column_filter(&freq.column_name, &entry.value, false);
            let drilled = Index::build(&result, &clause, None, false, None, &none);
            assert_eq!(
                drilled.filtered.len(),
                entry.count,
                "drilldown clause {clause:?} for {:?}",
                entry.value
            );
            let excluded_clause = format_column_filter(&freq.column_name, &entry.value, true);
            let excluded = Index::build(&result, &excluded_clause, None, false, None, &none);
            assert_eq!(
                excluded.filtered.len(),
                freq.total_rows - entry.count,
                "exclude clause {excluded_clause:?} for {:?}",
                entry.value
            );
        }

        // append_filter_clause deduplicates identical clauses
        let q1 = append_filter_clause("", "PID:=4");
        assert_eq!(q1, "PID:=4");
        let q2 = append_filter_clause(&q1, "PID:=4");
        assert_eq!(q2, "PID:=4");
        let q3 = append_filter_clause(&q1, "\"Process Name\":=\"System Idle\"");
        assert_eq!(q3, "PID:=4 \"Process Name\":=\"System Idle\"");

        // Cancellation returns None
        assert!(index.frequency_table(&result, 2, &|| true).is_none());
        assert!(!freq.truncated);
    }

    #[test]
    fn frequency_table_limited_truncates_preserves_unique_count_and_sorts_by_sort_key() {
        let mut result = results(&[
            ["10", "1", "a"],
            ["2", "1", "b"],
            ["0x10", "1", "c"],
            ["255", "1", "d"],
            ["0xff", "1", "e"],
            ["10", "1", "f"],
        ]);
        result.columns = vec!["PID".into(), "PPID".into(), "Name".into()];
        let none = HashSet::new();
        let index = Index::build(&result, "", None, false, None, &none);

        // Full order on PID: "10" (count 2), then count-1 ties sorted numerically:
        // "2", "0x10" (16), then "0xff" / "255" (both 255, tie-broken lexicographically).
        let full = index
            .frequency_table_limited(&result, 0, 10, &|| false)
            .unwrap();
        assert!(!full.truncated);
        assert_eq!(full.total_rows, 6);
        assert_eq!(full.unique_values, 5);
        assert_eq!(
            full.entries
                .iter()
                .map(|e| (e.value.as_str(), e.count))
                .collect::<Vec<_>>(),
            vec![("10", 2), ("2", 1), ("0x10", 1), ("0xff", 1), ("255", 1)]
        );

        // Limited to top 3 entries -> keeps true unique_values=5, sets truncated=true.
        let capped = index
            .frequency_table_limited(&result, 0, 3, &|| false)
            .unwrap();
        assert!(capped.truncated);
        assert_eq!(capped.total_rows, 6);
        assert_eq!(capped.unique_values, 5);
        assert_eq!(capped.entries.len(), 3);
        assert_eq!(
            capped
                .entries
                .iter()
                .map(|e| e.value.as_str())
                .collect::<Vec<_>>(),
            vec!["10", "2", "0x10"]
        );

        // Limit 0 still reports true unique_values and truncated=true without panicking.
        let zero = index
            .frequency_table_limited(&result, 0, 0, &|| false)
            .unwrap();
        assert!(zero.truncated);
        assert_eq!(zero.unique_values, 5);
        assert!(zero.entries.is_empty());
    }
}
