//! Query parameters of `/v1/rows` (`docs/db/SPEC.md` §6.2) and the SQL built from them. Every
//! identifier comes from the catalog and is quoted; every value is a bound parameter.

use crate::catalog::{quote_ident, Table};
use crate::error::ApiError;
use serde_json::{json, Value};
use tokio_postgres::types::ToSql;

pub const DEFAULT_LIMIT: i64 = 100;
pub const MAX_LIMIT: i64 = 1000;
/// Largest `offset`: far from any overflow of `offset + limit` in Postgres's `int8`.
pub const MAX_OFFSET: i64 = 1_000_000_000_000;
/// Filters per request and values in one `in` list (§6).
pub const MAX_FILTERS: usize = 50;
pub const MAX_IN_VALUES: usize = 500;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    Eq,
    Neq,
    Gt,
    Gte,
    Lt,
    Lte,
    Like,
    Ilike,
    In(Vec<String>),
    IsNull,
    NotNull,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filter {
    pub column: String,
    pub op: Op,
    /// The operand of a comparison or pattern operator.
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Order {
    pub column: String,
    pub desc: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowQuery {
    /// `None` is `*`.
    pub select: Option<Vec<String>>,
    pub filters: Vec<Filter>,
    pub order: Vec<Order>,
    pub limit: i64,
    pub offset: i64,
}

fn bad_filter(column: &str) -> ApiError {
    ApiError::bad(
        "invalid_filter",
        format!("the filter on {column:?} is not <op>.<value> with op one of eq neq gt gte lt lte like ilike in is not.is"),
    )
}

/// `(a,b,"c,d")`: comma-separated, values may be double-quoted (with `\` escapes).
fn parse_list(column: &str, s: &str) -> Result<Vec<String>, ApiError> {
    let inner = s
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .ok_or_else(|| bad_filter(column))?;
    let mut out = Vec::new();
    let mut chars = inner.chars().peekable();
    if inner.is_empty() {
        return Ok(out);
    }
    loop {
        let mut item = String::new();
        if chars.peek() == Some(&'"') {
            chars.next();
            loop {
                match chars.next() {
                    Some('\\') => item.push(chars.next().ok_or_else(|| bad_filter(column))?),
                    Some('"') => break,
                    Some(c) => item.push(c),
                    None => return Err(bad_filter(column)),
                }
            }
            match chars.next() {
                Some(',') => {
                    out.push(item);
                    continue;
                }
                None => {
                    out.push(item);
                    return Ok(out);
                }
                Some(_) => return Err(bad_filter(column)),
            }
        }
        loop {
            match chars.next() {
                Some(',') => break,
                Some(c) => item.push(c),
                None => {
                    out.push(item);
                    return Ok(out);
                }
            }
        }
        out.push(item);
    }
}

fn parse_filter(column: &str, spec: &str) -> Result<Filter, ApiError> {
    let filter = |op, value: &str| Filter {
        column: column.into(),
        op,
        value: value.into(),
    };
    if spec == "is.null" {
        return Ok(filter(Op::IsNull, ""));
    }
    if spec == "not.is.null" {
        return Ok(filter(Op::NotNull, ""));
    }
    let (op, value) = spec.split_once('.').ok_or_else(|| bad_filter(column))?;
    let op = match op {
        "eq" => Op::Eq,
        "neq" => Op::Neq,
        "gt" => Op::Gt,
        "gte" => Op::Gte,
        "lt" => Op::Lt,
        "lte" => Op::Lte,
        "like" => Op::Like,
        "ilike" => Op::Ilike,
        "in" => Op::In(parse_list(column, value)?),
        _ => return Err(bad_filter(column)),
    };
    Ok(filter(op, value))
}

fn too_many_filters() -> ApiError {
    ApiError::bad(
        "too_many_filters",
        format!(
            "at most {MAX_FILTERS} filters per request and {MAX_IN_VALUES} values in an in list"
        ),
    )
}

fn parse_int(name: &str, v: &str) -> Result<i64, ApiError> {
    v.parse::<i64>()
        .ok()
        .filter(|n| *n >= 0)
        .ok_or_else(|| ApiError::bad("invalid_query", format!("{name} must be a whole number")))
}

impl RowQuery {
    /// Parse query parameters in order. Names other than `select`, `order`, `limit` and
    /// `offset` are column filters.
    pub fn parse(params: &[(String, String)]) -> Result<RowQuery, ApiError> {
        let mut q = RowQuery {
            select: None,
            filters: Vec::new(),
            order: Vec::new(),
            limit: DEFAULT_LIMIT,
            offset: 0,
        };
        for (k, v) in params {
            match k.as_str() {
                "select" => {
                    let v = v.trim();
                    if v != "*" {
                        let mut cols: Vec<String> = Vec::new();
                        for c in v.split(',').map(str::trim) {
                            if c.is_empty() {
                                return Err(ApiError::bad(
                                    "invalid_query",
                                    "select lists an empty column name",
                                ));
                            }
                            if !cols.iter().any(|x| x == c) {
                                cols.push(c.into());
                            }
                        }
                        q.select = Some(cols);
                    }
                }
                "order" => {
                    for part in v.split(',').map(str::trim) {
                        let (column, desc) = match part.rsplit_once('.') {
                            Some((c, "asc")) => (c, false),
                            Some((c, "desc")) => (c, true),
                            _ => (part, false),
                        };
                        if column.is_empty() {
                            return Err(ApiError::bad(
                                "invalid_query",
                                "order lists an empty column name",
                            ));
                        }
                        q.order.push(Order {
                            column: column.into(),
                            desc,
                        });
                    }
                }
                "limit" => q.limit = parse_int("limit", v)?.min(MAX_LIMIT),
                "offset" => {
                    q.offset = parse_int("offset", v)?;
                    if q.offset > MAX_OFFSET {
                        return Err(ApiError::bad(
                            "invalid_query",
                            format!("offset must be at most {MAX_OFFSET}"),
                        ));
                    }
                }
                column => {
                    if q.filters.len() == MAX_FILTERS {
                        return Err(too_many_filters());
                    }
                    let f = parse_filter(column, v)?;
                    if matches!(&f.op, Op::In(vs) if vs.len() > MAX_IN_VALUES) {
                        return Err(too_many_filters());
                    }
                    q.filters.push(f);
                }
            }
        }
        Ok(q)
    }

    /// Every column named exists, and none used to filter or order is locked (`400
    /// locked_column`): the server cannot compare what it cannot read.
    pub fn check(&self, t: &Table) -> Result<(), ApiError> {
        for c in self.select.iter().flatten() {
            known(t, c)?;
        }
        for c in self
            .filters
            .iter()
            .map(|f| &f.column)
            .chain(self.order.iter().map(|o| &o.column))
        {
            if known(t, c)?.lock.is_some() {
                return Err(ApiError::bad(
                    "locked_column",
                    format!("column {c:?} is locked: it cannot be used to filter or order"),
                ));
            }
        }
        Ok(())
    }
}

/// The column, or `400 unknown_column`.
pub fn known<'t>(t: &'t Table, column: &str) -> Result<&'t crate::catalog::Column, ApiError> {
    t.column(column).ok_or_else(|| {
        ApiError::bad(
            "unknown_column",
            format!("table {:?} has no column {column:?}", t.name),
        )
    })
}

/// A bound parameter.
#[derive(Debug)]
pub enum Param {
    Json(Value),
    Text(String),
    Int(i64),
}

impl Param {
    pub fn as_sql(&self) -> &(dyn ToSql + Sync) {
        match self {
            Param::Json(v) => v,
            Param::Text(s) => s,
            Param::Int(n) => n,
        }
    }
}

/// SQL text and its parameters, built together so placeholders always match.
#[derive(Debug, Default)]
pub struct Sql {
    pub text: String,
    pub params: Vec<Param>,
}

impl Sql {
    /// Add a parameter; returns its placeholder (`$n`).
    pub fn bind(&mut self, p: Param) -> String {
        self.params.push(p);
        format!("${}", self.params.len())
    }

    pub fn refs(&self) -> Vec<&(dyn ToSql + Sync)> {
        self.params.iter().map(Param::as_sql).collect()
    }
}

/// `alias."c"` for each column, or every visible column (never a reserved `_hs_` one, §6.4.1).
pub fn projection(t: &Table, select: Option<&[String]>, alias: &str) -> String {
    match select {
        None => t.star(alias),
        Some(cols) => cols
            .iter()
            .map(|c| format!("{alias}.{}", quote_ident(c)))
            .collect::<Vec<_>>()
            .join(", "),
    }
}

/// ` WHERE …` for `filters` on table alias `alias` (empty if none). A value is converted to the
/// column's type by Postgres itself: `(jsonb_populate_record(NULL::<table>, {"c": value})).c`.
pub fn where_clause(t: &Table, filters: &[Filter], alias: &str, sql: &mut Sql) -> String {
    let table = t.sql_name();
    let mut parts = Vec::new();
    for f in filters {
        let c = quote_ident(&f.column);
        let col = format!("{alias}.{c}");
        let typed = |sql: &mut Sql, v: &str| {
            let p = sql.bind(Param::Json(json!({ &f.column: v })));
            format!("(jsonb_populate_record(NULL::{table}, {p}::jsonb)).{c}")
        };
        let cmp = |sql: &mut Sql, op: &str| format!("{col} {op} {}", typed(sql, &f.value));
        parts.push(match &f.op {
            Op::Eq => cmp(sql, "="),
            Op::Neq => cmp(sql, "<>"),
            Op::Gt => cmp(sql, ">"),
            Op::Gte => cmp(sql, ">="),
            Op::Lt => cmp(sql, "<"),
            Op::Lte => cmp(sql, "<="),
            Op::Like | Op::Ilike => {
                let op = if f.op == Op::Like { "LIKE" } else { "ILIKE" };
                let p = sql.bind(Param::Text(f.value.clone()));
                format!("{col}::text {op} {p}::text")
            }
            Op::In(values) => {
                let items: Vec<Value> = values.iter().map(|v| json!({ &f.column: v })).collect();
                let p = sql.bind(Param::Json(Value::Array(items)));
                format!(
                    "{col} IN (SELECT (jsonb_populate_record(NULL::{table}, e.v)).{c} FROM jsonb_array_elements({p}::jsonb) AS e(v))"
                )
            }
            Op::IsNull => format!("{col} IS NULL"),
            Op::NotNull => format!("{col} IS NOT NULL"),
        });
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", parts.join(" AND "))
    }
}

/// ` ORDER BY …` (empty if none).
pub fn order_clause(order: &[Order], alias: &str) -> String {
    if order.is_empty() {
        return String::new();
    }
    let parts: Vec<String> = order
        .iter()
        .map(|o| {
            format!(
                "{alias}.{} {}",
                quote_ident(&o.column),
                if o.desc { "DESC" } else { "ASC" }
            )
        })
        .collect();
    format!(" ORDER BY {}", parts.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn parses_every_operator() {
        let q = RowQuery::parse(&p(&[
            ("a", "eq.1"),
            ("a", "neq.x.y"),
            ("b", "gt.1"),
            ("b", "gte.1"),
            ("b", "lt.1"),
            ("b", "lte.1"),
            ("c", "like.a%"),
            ("c", "ilike.A%"),
            ("d", "in.(1,\"x,y\",\"q\\\"\")"),
            ("e", "is.null"),
            ("e", "not.is.null"),
        ]))
        .unwrap();
        let ops: Vec<&Op> = q.filters.iter().map(|f| &f.op).collect();
        assert_eq!(ops[0], &Op::Eq);
        assert_eq!(q.filters[1].value, "x.y");
        assert_eq!(
            ops[8],
            &Op::In(vec!["1".into(), "x,y".into(), "q\"".into()])
        );
        assert_eq!(ops[9], &Op::IsNull);
        assert_eq!(ops[10], &Op::NotNull);
        assert_eq!(q.limit, DEFAULT_LIMIT);
    }

    #[test]
    fn select_order_limit_offset() {
        let q = RowQuery::parse(&p(&[
            ("select", "a, b,a"),
            ("order", "a.desc,b.asc,c"),
            ("limit", "5000"),
            ("offset", "7"),
        ]))
        .unwrap();
        assert_eq!(q.select, Some(vec!["a".into(), "b".into()]));
        assert_eq!(
            q.order,
            vec![
                Order {
                    column: "a".into(),
                    desc: true
                },
                Order {
                    column: "b".into(),
                    desc: false
                },
                Order {
                    column: "c".into(),
                    desc: false
                },
            ]
        );
        assert_eq!((q.limit, q.offset), (MAX_LIMIT, 7));
    }

    #[test]
    fn bounds_filters_and_offset() {
        let many: Vec<(String, String)> = (0..=MAX_FILTERS)
            .map(|i| (format!("c{i}"), "eq.1".to_string()))
            .collect();
        assert_eq!(
            RowQuery::parse(&many[..MAX_FILTERS]).unwrap().filters.len(),
            MAX_FILTERS
        );
        assert_eq!(RowQuery::parse(&many).unwrap_err().code, "too_many_filters");
        let list = |n: usize| {
            let vs: Vec<String> = (0..n).map(|i| i.to_string()).collect();
            p(&[("a", &format!("in.({})", vs.join(",")))])
        };
        assert!(RowQuery::parse(&list(MAX_IN_VALUES)).is_ok());
        assert_eq!(
            RowQuery::parse(&list(MAX_IN_VALUES + 1)).unwrap_err().code,
            "too_many_filters"
        );
        assert!(RowQuery::parse(&p(&[("offset", "1000000000000")])).is_ok());
        assert_eq!(
            RowQuery::parse(&p(&[("offset", "1000000000001")]))
                .unwrap_err()
                .code,
            "invalid_query"
        );
        assert!(RowQuery::parse(&p(&[("offset", "99999999999999999999")])).is_err());
    }

    #[test]
    fn refuses_malformed_parameters() {
        for bad in [
            ("a", "between.1"),
            ("a", "eq"),
            ("a", "in.1,2"),
            ("a", "in.(\"x)"),
            ("a", "is.true"),
            ("limit", "-1"),
            ("offset", "x"),
            ("select", "a,,b"),
        ] {
            assert!(RowQuery::parse(&p(&[bad])).is_err(), "{bad:?}");
        }
        assert_eq!(
            RowQuery::parse(&p(&[("a", "in.()")])).unwrap().filters[0].op,
            Op::In(vec![])
        );
    }
}
