//! Analyzer output schema. Mirrored by backend/app/schemas.py — change both together.
use serde::Serialize;

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Serialize, Default)]
pub struct Analysis {
    pub schema_version: u32,
    pub root: String,
    pub is_anchor_workspace: bool,
    pub crates: Vec<CrateInfo>,
    pub programs: Vec<ProgramInfo>,
    pub state_accounts: Vec<StateAccount>,
    pub accounts_structs: Vec<AccountsStruct>,
    pub functions: Vec<Function>,
    pub findings: Vec<Finding>,
    pub parse_errors: Vec<ParseError>,
}

/// A security finding. Every field below must trace to real code — see CLAUDE.md Critical Rule 2.
#[derive(Serialize)]
pub struct Finding {
    pub id: String,
    pub rule_id: String,
    pub title: String,
    pub severity: &'static str,
    pub confidence: &'static str,
    pub origin: &'static str,
    pub file: String,
    pub line: usize,
    pub function: Option<String>,
    pub account: Option<String>,
    pub code_evidence: String,
    pub description: String,
    pub impact: String,
    pub recommendation: String,
    pub detection_method: String,
    pub node_ids: Vec<String>,
    pub cwe: Option<&'static str>,
}

#[derive(Serialize)]
pub struct CrateInfo {
    pub name: String,
    pub manifest: String,
    pub src_dir: String,
    pub is_anchor: bool,
}

#[derive(Serialize)]
pub struct ProgramInfo {
    pub name: String,
    pub file: String,
    pub line: usize,
    pub program_id: Option<String>,
    pub instructions: Vec<String>,
}

#[derive(Serialize)]
pub struct StateAccount {
    pub name: String,
    pub file: String,
    pub line: usize,
    pub fields: Vec<Field>,
}

#[derive(Serialize)]
pub struct Field {
    pub name: String,
    pub ty: String,
}

/// A `#[derive(Accounts)]` struct: one instruction's account context.
#[derive(Serialize)]
pub struct AccountsStruct {
    pub name: String,
    pub file: String,
    pub line: usize,
    pub accounts: Vec<AccountEntry>,
}

#[derive(Serialize)]
pub struct AccountEntry {
    pub name: String,
    pub line: usize,
    pub ty_raw: String,
    /// Signer | Account | AccountInfo | UncheckedAccount | Program | SystemAccount | Sysvar | ...
    pub kind: String,
    pub inner_ty: Option<String>,
    pub is_signer_type: bool,
    pub is_mut: bool,
    pub is_init: bool,
    pub has_account_attr: bool,
    pub constraints: Vec<Constraint>,
}

#[derive(Serialize)]
pub struct Constraint {
    pub key: String,
    pub value: Option<String>,
    pub raw: String,
}

#[derive(Serialize)]
pub struct Function {
    pub name: String,
    pub file: String,
    pub line: usize,
    pub end_line: usize,
    pub module_path: String,
    /// The struct an `impl` block belongs to. Anchor validates with
    /// `#[access_control(ctx.accounts.validate())]`, so the check lives in `impl <Accounts>` and
    /// not in the handler; without this the rules cannot find it.
    pub impl_type: Option<String>,
    pub is_instruction: bool,
    pub program: Option<String>,
    pub ctx_type: Option<String>,
    pub params: Vec<Field>,
    pub return_ty: Option<String>,
    pub calls: Vec<Call>,
    pub macros: Vec<MacroUse>,
    pub account_reads: Vec<String>,
}

#[derive(Serialize)]
pub struct Call {
    pub callee: String,
    pub line: usize,
    pub is_cpi: bool,
}

/// `require!`, `require_keys_eq!`, `assert!` ... — manual validation the rule engine must credit.
#[derive(Serialize)]
pub struct MacroUse {
    pub name: String,
    pub line: usize,
    pub raw: String,
}

#[derive(Serialize)]
pub struct ParseError {
    pub file: String,
    pub message: String,
}
