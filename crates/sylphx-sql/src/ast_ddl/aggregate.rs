//! Aggregate declarations.

use super::{Ident, Name, TypeName};

/// `CREATE [OR REPLACE] AGGREGATE` definition (old or new syntax).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreateAggregate {
    /// OR REPLACE modifier.
    pub replace: bool,
    /// Qualified aggregate name.
    pub name: Name,
    /// Argument types for modern syntax (`None` for old syntax, `Some(vec![])` for `(*)`).
    pub args: Option<Vec<TypeName>>,
    /// Number of direct arguments before `ORDER BY` for ordered-set aggregates.
    pub direct_args: Option<usize>,
    /// Per-argument VARIADIC flag aligned with `args`.
    pub variadic_args: Vec<bool>,
    /// SUPPORT specified as an identifier path. String literals remain in
    /// options so recovery can recognize the older all-string WAL spelling.
    pub support: Option<Name>,
    /// Key-value definition options in source order.
    pub options: Vec<(Ident, String)>,
}
