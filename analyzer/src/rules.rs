//! Security rule engine. Spec: docs/security-rules.md
//!
//! Each rule pairs a detection condition with a suppression condition for whatever Anchor
//! already guarantees. A missing pattern is never, on its own, a finding (CLAUDE.md rule 3).
use crate::model::*;
use std::collections::{HashMap, HashSet};
use std::path::Path;

const CRITICAL: &str = "critical";
const HIGH: &str = "high";
const MEDIUM: &str = "medium";
const CONFIRMED: &str = "confirmed";
const NEEDS_REVIEW: &str = "needs_review";

/// Account names that are authorities by convention. `*_signer` is excluded on purpose:
/// in Anchor it almost always names a PDA used as a CPI authority, not a wallet.
const AUTHORITY_WORDS: [&str; 6] = ["authority", "admin", "owner", "creator", "manager", "governance"];

/// Anchor validates these itself, or they are not subjects of ownership at all.
const OWNER_CHECKED_KINDS: [&str; 8] = [
    "Account", "InterfaceAccount", "AccountLoader", "Program", "Sysvar", "Interface",
    "SystemAccount", "Signer",
];

/// Well-known accounts that carry no caller authority.
const INFRA_NAMES: [&str; 9] = [
    "system_program", "token_program", "token_2022_program", "associated_token_program",
    "rent", "clock", "instructions", "sysvar", "event_authority",
];

/// Constraints that pin an account's identity, making an owner check redundant.
const IDENTITY_CONSTRAINTS: [&str; 3] = ["owner", "address", "constraint"];

/// Constraint families where Anchor derives the address itself (ATAs, mints, token accounts).
/// An account pinned this way is already address-validated — `seeds` would be redundant.
const DERIVED_PREFIXES: [&str; 4] = ["associated_token::", "token::", "mint::", "extensions::"];

pub fn run(analysis: &mut Analysis, root: &Path) {
    let src = SourceCache::new(root);
    let ctx = Ctx::build(analysis);
    let mut out: Vec<Finding> = Vec::new();

    for st in &analysis.accounts_structs {
        tf001_no_signer(&ctx, &src, st, &mut out);
        for e in &st.accounts {
            tf001_authority_not_signer(&ctx, &src, st, e, &mut out);
            tf002_missing_owner(&ctx, &src, st, e, &mut out);
            tf003_pda_validation(&ctx, &src, st, e, &mut out);
            tf004_relationship(&ctx, &src, st, e, &mut out);
            tf006_close_target(&ctx, &src, st, e, &mut out);
        }
    }
    for f in &analysis.functions {
        tf005_arbitrary_cpi(&ctx, &src, f, &mut out);
    }

    // Severity order first so the report and the UI lead with what matters.
    out.sort_by_key(|f| (sev_rank(f.severity), f.file.clone(), f.line));
    for (i, f) in out.iter_mut().enumerate() {
        f.id = format!("finding:{}-{:03}", f.rule_id, i + 1);
    }
    analysis.findings = out;
}

fn sev_rank(s: &str) -> u8 {
    match s {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    }
}

// ---------------------------------------------------------------- context

/// Every lookup is keyed by (crate, name). A monorepo of Solana examples has dozens of structs
/// called `Withdraw` and dozens of state types called `Vault`; keying by bare name cross-wires
/// unrelated programs and attributes findings to the wrong code.
type Key<'a> = (&'a str, &'a str);

struct Ctx<'a> {
    crates: &'a [CrateInfo],
    /// Accounts-struct -> the instructions that take it as their Context.
    instructions: HashMap<Key<'a>, Vec<&'a Function>>,
    /// State struct -> the file it is declared in, and its Pubkey fields. The file matters:
    /// state often lives in `state.rs` while the accounts struct is in `lib.rs`, and the node
    /// id must point at the declaration or the graph link breaks.
    pubkey_fields: HashMap<Key<'a>, (&'a str, Vec<&'a str>)>,
    /// State type -> an accounts struct that *does* derive it as a PDA. The strongest PDA evidence.
    pda_types: HashMap<Key<'a>, (&'a str, String)>,
    structs: HashMap<Key<'a>, &'a AccountsStruct>,
    /// State types declared in each crate. SPL types like `Mint`/`TokenAccount` are not here,
    /// so PDA reasoning never fires on accounts the program does not itself define.
    state_types: HashSet<Key<'a>>,
    /// Accounts-struct -> its `impl` methods. Anchor's `#[access_control(ctx.accounts.validate())]`
    /// puts the authorization check there, so a rule that reads only the handler sees nothing.
    validators: HashMap<Key<'a>, Vec<&'a Function>>,
    program: Option<&'a str>,
}

impl<'a> Ctx<'a> {
    fn build(a: &'a Analysis) -> Self {
        let crates = a.crates.as_slice();
        let ckey = |file: &str| -> &'a str { crate_of(crates, file) };

        // Any function taking `Context<S>` is the handler for `S`. Matching on `is_instruction`
        // alone loses programs that dispatch to `handle_*` helpers, or whose `#[program]` module
        // is generated or commented out — and then no rule can see the checks in the body.
        let mut instructions: HashMap<Key, Vec<&Function>> = HashMap::new();
        for f in &a.functions {
            if let Some(ctx_ty) = f.ctx_type.as_deref() {
                let v = instructions.entry((ckey(&f.file), ctx_ty)).or_default();
                if f.is_instruction {
                    v.insert(0, f);
                } else {
                    v.push(f);
                }
            }
        }
        let mut validators: HashMap<Key, Vec<&Function>> = HashMap::new();
        for f in &a.functions {
            if let Some(t) = f.impl_type.as_deref() {
                validators.entry((ckey(&f.file), t)).or_default().push(f);
            }
        }
        let pubkey_fields = a
            .state_accounts
            .iter()
            .map(|s| {
                let fields = s
                    .fields
                    .iter()
                    .filter(|f| f.ty.contains("Pubkey"))
                    .map(|f| f.name.as_str())
                    .collect();
                ((ckey(&s.file), s.name.as_str()), (s.file.as_str(), fields))
            })
            .collect();

        let state_types: HashSet<Key> = a
            .state_accounts
            .iter()
            .map(|s| (ckey(&s.file), s.name.as_str()))
            .collect();

        let mut pda_types: HashMap<Key, (&str, String)> = HashMap::new();
        for st in &a.accounts_structs {
            for e in &st.accounts {
                let Some(inner) = e.inner_ty.as_deref() else { continue };
                let k = (ckey(&st.file), inner);
                if !state_types.contains(&k) {
                    continue;
                }
                if let Some(seeds) = value_of(e, "seeds") {
                    pda_types.entry(k).or_insert((st.name.as_str(), seeds));
                }
            }
        }
        Ctx {
            crates,
            instructions,
            pubkey_fields,
            pda_types,
            state_types,
            validators,
            structs: a
                .accounts_structs
                .iter()
                .map(|s| ((ckey(&s.file), s.name.as_str()), s))
                .collect(),
            program: a.programs.first().map(|p| p.name.as_str()),
        }
    }

    fn key(&self, file: &'a str, name: &'a str) -> Key<'a> {
        (crate_of(self.crates, file), name)
    }

    fn accounts_struct(&self, file: &str, name: &str) -> Option<&'a AccountsStruct> {
        self.structs.get(&(crate_of(self.crates, file), name)).copied()
    }

    /// True when an `impl <struct>` method asserts something about `subject`. Anchor's
    /// `access_control` runs these before the handler, so they are part of the instruction.
    fn validated_in_impl(&self, file: &str, struct_name: &str, subject: &str) -> bool {
        self.validators
            .get(&(crate_of(self.crates, file), struct_name))
            .is_some_and(|fns| {
                fns.iter().any(|f| {
                    body_mentions(
                        f,
                        &["require_keys_eq", "require_eq", "require", "find_program_address"],
                        subject,
                    )
                })
            })
    }

    /// True when an `impl <struct>` method performs any assertion at all. Used only to refuse a
    /// `confirmed` verdict: a check we cannot attribute is still a check.
    fn has_impl_checks(&self, file: &str, struct_name: &str) -> bool {
        self.validators
            .get(&(crate_of(self.crates, file), struct_name))
            .is_some_and(|fns| fns.iter().any(|f| !f.macros.is_empty()))
    }

    fn ix_for(&self, file: &str, struct_name: &str) -> Option<&'a Function> {
        self.instructions
            .get(&(crate_of(self.crates, file), struct_name))
            .and_then(|v| v.first())
            .copied()
    }
}

/// The crate a repo-relative file belongs to: the longest `src/` prefix that matches.
fn crate_of<'a>(crates: &'a [CrateInfo], file: &str) -> &'a str {
    crates
        .iter()
        .filter(|c| file.starts_with(c.src_dir.as_str()))
        .max_by_key(|c| c.src_dir.len())
        .map(|c| c.src_dir.as_str())
        .unwrap_or("")
}

// ---------------------------------------------------------------- rules

/// TF-001a — reported once per instruction. An account context where *nothing* signs is a
/// structural fact, far stronger than any per-field name heuristic, so it is anchored at the
/// struct rather than at an arbitrary field inside it.
fn tf001_no_signer(ctx: &Ctx, src: &SourceCache, st: &AccountsStruct, out: &mut Vec<Finding>) {
    if st.accounts.iter().any(|a| a.is_signer_type || has(a, "signer")) {
        return;
    }
    // A read-only instruction that signs nothing is not by itself a privilege problem.
    let ix = ctx.ix_for(&st.file, &st.name);
    let mutates = st.accounts.iter().any(|a| a.is_mut);
    let does_cpi = ix.map(|f| f.calls.iter().any(|c| c.is_cpi)).unwrap_or(false);
    if !mutates && !does_cpi {
        return;
    }
    if all_writes_pinned(st) {
        return;
    }
    // `access_control` may verify the caller before the handler runs.
    if ctx.has_impl_checks(&st.file, &st.name) {
        return;
    }
    // Suppression: the body may verify a signature by hand.
    if let Some(f) = ix {
        if f.macros.iter().any(|m| m.raw.contains("is_signer")) {
            return;
        }
        // Interface entry points (SPL Transfer Hook, Anchor fallback) are called by another
        // program, so no signer can exist by construction.
        if matches!(f.name.as_str(), "transfer_hook" | "fallback") {
            return;
        }
    }
    let authorities: Vec<&str> = st
        .accounts
        .iter()
        .filter(|a| is_authority_name(&a.name) && !is_infra(&a.name))
        .map(|a| a.name.as_str())
        .collect();

    // Without the handler we cannot see a manual `is_signer` check, so the structural fact is
    // all we have — reporting it as confirmed would claim a body we never read.
    let (severity, confidence, body_clause) = match ix {
        Some(_) => (HIGH, CONFIRMED, "and the body performs no `is_signer` check, "),
        None => (
            MEDIUM,
            NEEDS_REVIEW,
            "and the handler for this context could not be located, so a manual signature check \
             in the body cannot be ruled out — ",
        ),
    };
    out.push(Finding {
        id: String::new(),
        rule_id: "TF-001".into(),
        title: "Instruction requires no signature".into(),
        severity,
        confidence,
        origin: "static",
        file: st.file.clone(),
        line: st.line,
        function: ix.map(|f| f.name.clone()),
        account: Some(st.name.clone()),
        code_evidence: src.lines(&st.file, st.line, 1),
        description: format!(
            "No account in `{}` is a `Signer<'info>` or carries `#[account(signer)]`, {body_clause}\
             yet the instruction {}.{}",
            st.name,
            match (mutates, does_cpi) {
                (true, true) => "mutates accounts and performs a CPI",
                (true, false) => "mutates accounts",
                _ => "performs a CPI",
            },
            if authorities.is_empty() {
                String::new()
            } else {
                format!(" Authority-named accounts present: {}.", authorities.join(", "))
            }
        ),
        impact: "Any address can invoke this instruction. Nothing proves the caller controls the                  accounts it acts on, so privileged state changes and transfers are unauthenticated."
            .into(),
        recommendation: "Add the account that must authorize this instruction as `Signer<'info>`,                          and tie it to the stored authority with `has_one` or a `constraint`."
            .into(),
        detection_method: "ast_rule:tf001_context_has_no_signer".into(),
        node_ids: ix_id(ctx, ix).into_iter().collect(),
        cwe: Some("CWE-306"),
    });
}

/// TF-001b — a signature exists, but an authority-named account is not the one providing it.
/// Reported for review only: in Anchor this pattern is usually a PDA used as a CPI authority.
fn tf001_authority_not_signer(
    ctx: &Ctx,
    src: &SourceCache,
    st: &AccountsStruct,
    e: &AccountEntry,
    out: &mut Vec<Finding>,
) {
    if !is_unchecked(&e.kind) || !is_authority_name(&e.name) || is_infra(&e.name) {
        return;
    }
    if e.is_signer_type || has(e, "signer") {
        return;
    }
    // `seeds` means the program derives this address itself — it is a PDA authority, not a caller.
    if has(e, "seeds") || is_address_derived(e) {
        return;
    }
    // Handled by TF-001a, which states the problem more precisely.
    if !st.accounts.iter().any(|a| a.is_signer_type || has(a, "signer")) {
        return;
    }
    let ix = ctx.ix_for(&st.file, &st.name);
    if let Some(f) = ix {
        if body_mentions(f, &["is_signer"], &e.name) {
            return;
        }
    }

    out.push(Finding {
        id: String::new(),
        rule_id: "TF-001".into(),
        title: "Authority account does not sign".into(),
        severity: MEDIUM,
        confidence: NEEDS_REVIEW,
        origin: "static",
        file: st.file.clone(),
        line: e.line,
        function: ix.map(|f| f.name.clone()),
        account: Some(format!("{}.{}", st.name, e.name)),
        code_evidence: src.field(&st.file, e.line),
        description: format!(
            "`{}.{}` is named as an authority but is declared `{}`, so it does not sign. Another              account in this context does sign, so this may be a program-derived authority used for              a CPI rather than a caller authority — confirm which.",
            st.name, e.name, e.kind
        ),
        impact: "If this is meant to be a caller authority, any address can be supplied for it. If                  it is a PDA authority, add the derivation so that intent is enforced."
            .into(),
        recommendation: format!(
            "Either declare `{}` as `Signer<'info>`, or add the `seeds`/`bump` that derive it.",
            e.name
        ),
        detection_method: "ast_rule:tf001_authority_not_signer".into(),
        node_ids: vec![
            acct_id(&st.file, &st.name, &e.name),
            auth_id(&st.file, &st.name, &e.name),
        ]
        .into_iter()
        .chain(ix_id(ctx, ix))
        .collect(),
        cwe: Some("CWE-306"),
    });
}

fn tf002_missing_owner(
    ctx: &Ctx,
    src: &SourceCache,
    st: &AccountsStruct,
    e: &AccountEntry,
    out: &mut Vec<Finding>,
) {
    if !is_unchecked(&e.kind) || is_infra(&e.name) {
        return;
    }
    // Suppression: Anchor's typed wrappers verify the owning program and the discriminator.
    if OWNER_CHECKED_KINDS.contains(&e.kind.as_str()) {
        return;
    }
    if IDENTITY_CONSTRAINTS.iter().any(|k| has(e, k)) {
        return;
    }
    // `seeds` pins the address by derivation, and `init` means this program creates the account
    // and therefore owns it. Either way an owner check adds nothing. `signer` makes it a wallet:
    // Anchor verifies the signature and a wallet is owned by the system program, so there is no
    // owning program worth asserting.
    if has(e, "seeds") || e.is_init || has(e, "signer") || e.is_signer_type || is_address_derived(e) {
        return;
    }
    let ix = ctx.ix_for(&st.file, &st.name);
    if let Some(f) = ix {
        if body_mentions(f, &["owner", "require_keys_eq"], &e.name) {
            return;
        }
    }
    // Only report accounts the instruction actually touches. `account_reads` tracks
    // `ctx.accounts.X` access, which is not exhaustive, so an untouched account is reported as
    // nothing rather than as a low-confidence finding.
    let used = ix.map(|f| f.account_reads.iter().any(|r| r == &e.name)).unwrap_or(false);
    if !used {
        return;
    }
    let (severity, confidence) = if src.has_check_doc(&st.file, e.line) {
        (MEDIUM, NEEDS_REVIEW)
    } else {
        (HIGH, CONFIRMED)
    };

    out.push(Finding {
        id: String::new(),
        rule_id: "TF-002".into(),
        title: "Missing owner check on unchecked account".into(),
        severity,
        confidence,
        origin: "static",
        file: st.file.clone(),
        line: e.line,
        function: ix.map(|f| f.name.clone()),
        account: Some(format!("{}.{}", st.name, e.name)),
        code_evidence: src.field(&st.file, e.line),
        description: format!(
            "`{}.{}` is a `{}`, so Anchor performs no owner or discriminator validation, and the \
             instruction declares no `owner`/`address`/`constraint` to pin its identity. {}",
            st.name, e.name, e.kind,
            if used {
                "The instruction reads or writes this account."
            } else {
                "The instruction does not appear to touch this account; confirm whether it is needed."
            }
        ),
        impact: "A caller can substitute an account owned by a different program, or a forged \
                 account with attacker-controlled contents, and the instruction will act on it."
            .into(),
        recommendation: format!(
            "Use the typed wrapper `Account<'info, T>` so Anchor verifies the owner and discriminator, \
             or pin it explicitly with `#[account(owner = <program>)]` / `#[account(address = <pubkey>)]` on `{}`.",
            e.name
        ),
        detection_method: "ast_rule:tf002_unchecked_account_no_owner".into(),
        node_ids: vec![acct_id(&st.file, &st.name, &e.name)]
            .into_iter()
            .chain(ix_id(ctx, ix))
            .collect(),
        cwe: Some("CWE-284"),
    });
}

fn tf003_pda_validation(
    ctx: &Ctx,
    src: &SourceCache,
    st: &AccountsStruct,
    e: &AccountEntry,
    out: &mut Vec<Finding>,
) {
    let Some(inner) = e.inner_ty.as_deref() else { return };
    // Only reason about state this program declares. An SPL `Mint` or `TokenAccount` is not a
    // PDA of this program, and treating it as one produced the bulk of the early false positives.
    if !ctx.state_types.contains(&ctx.key(&st.file, inner)) {
        return;
    }
    // Anchor derives ATAs and token accounts from their own constraint families.
    if is_address_derived(e) {
        return;
    }
    let ix = ctx.ix_for(&st.file, &st.name);

    // Case A: seeds present but no bump — the address is not canonically derived.
    if has(e, "seeds") && !has(e, "bump") {
        out.push(Finding {
            id: String::new(),
            rule_id: "TF-003".into(),
            title: "PDA derived without bump constraint".into(),
            severity: HIGH,
            confidence: CONFIRMED,
            origin: "static",
            file: st.file.clone(),
            line: e.line,
            function: ix.map(|f| f.name.clone()),
            account: Some(format!("{}.{}", st.name, e.name)),
            code_evidence: src.field(&st.file, e.line),
            description: format!(
                "`{}.{}` declares `seeds` but no `bump`, so Anchor cannot verify the address is the \
                 canonical PDA for those seeds.",
                st.name, e.name
            ),
            impact: "A non-canonical bump yields a different valid address for the same seeds, \
                     letting an attacker create a shadow account that passes seed validation."
                .into(),
            recommendation: "Add `bump` (on creation) or `bump = <stored_bump>` (on later use) to the \
                             `#[account(...)]` attribute."
                .into(),
            detection_method: "ast_rule:tf003_seeds_without_bump".into(),
            node_ids: vec![pda_id(&st.file, &st.name, &e.name)]
                .into_iter()
                .chain(ix_id(ctx, ix))
                .collect(),
            cwe: Some("CWE-345"),
        });
        return;
    }
    if has(e, "seeds") {
        return;
    }
    // Case B: the same state type IS derived as a PDA elsewhere in this program, but not here.
    // An in-program inconsistency is much stronger evidence than a name heuristic, so we only
    // report that, never "this looks like it should be a PDA".
    let Some((other_struct, other_seeds)) = ctx.pda_types.get(&ctx.key(&st.file, inner)) else { return };
    if *other_struct == st.name.as_str() {
        return;
    }
    // A constant-seed PDA is unique: no second account of the type exists to substitute in.
    if seeds_are_constant(other_seeds) {
        return;
    }
    // Suppression: a fresh account cannot be related to anything yet; and an explicit identity
    // constraint, a `has_one` tie, or a manual find_program_address check does the same job as
    // `seeds`. `has_one = authority` with a signing authority is the idiomatic Anchor way to
    // stop substitution, so treating it as unvalidated flags most correct programs.
    if is_fresh(e) || has(e, "has_one") || IDENTITY_CONSTRAINTS.iter().any(|k| has(e, k)) {
        return;
    }
    if struct_is_authority_gated(st) || has_opaque_pair_constraint(st, e) {
        return;
    }
    if ctx.validated_in_impl(&st.file, &st.name, &e.name) {
        return;
    }
    if let Some(f) = ix {
        if body_mentions(f, &["find_program_address", "create_program_address", "require_keys_eq"], &e.name) {
            return;
        }
    }

    out.push(Finding {
        id: String::new(),
        rule_id: "TF-003".into(),
        title: "PDA validation missing (seeds constraint absent)".into(),
        severity: CRITICAL,
        confidence: CONFIRMED,
        origin: "static",
        file: st.file.clone(),
        line: e.line,
        function: ix.map(|f| f.name.clone()),
        account: Some(format!("{}.{}", st.name, e.name)),
        code_evidence: src.field(&st.file, e.line),
        description: format!(
            "`{}.{}` holds state type `{}` without any `seeds` constraint, while `{}` in the same \
             program derives the same type as a PDA with `seeds = {}`. The address is therefore \
             caller-supplied here and program-derived there.",
            st.name, e.name, inner, other_struct, compact(other_seeds)
        ),
        impact: "A caller can pass any account of this type — including one they created and fully \
                 control — so every authority field inside it is attacker-chosen."
            .into(),
        recommendation: format!(
            "Mirror the derivation used in `{}`: add `seeds = {}` and `bump = <stored_bump>` to `{}`.",
            other_struct, compact(other_seeds), e.name
        ),
        detection_method: "ast_rule:tf003_pda_seeds_inconsistent".into(),
        node_ids: vec![
            pda_id(&st.file, &st.name, &e.name),
            acct_id(&st.file, &st.name, &e.name),
        ]
        .into_iter()
        .chain(ix_id(ctx, ix))
        .collect(),
        cwe: Some("CWE-345"),
    });
}

fn tf004_relationship(
    ctx: &Ctx,
    src: &SourceCache,
    st: &AccountsStruct,
    e: &AccountEntry,
    out: &mut Vec<Finding>,
) {
    if is_fresh(e) {
        return;
    }
    let Some(inner) = e.inner_ty.as_deref() else { return };
    let Some((state_file, fields)) = ctx.pubkey_fields.get(&ctx.key(&st.file, inner)) else {
        return;
    };
    if struct_is_authority_gated(st) || has_opaque_pair_constraint(st, e) {
        return;
    }
    let ix = ctx.ix_for(&st.file, &st.name);
    let seeds = value_of(e, "seeds").unwrap_or_default();

    for field in fields {
        // Only a Pubkey field that has a same-named account in this very context is checkable.
        if !st.accounts.iter().any(|a| a.name == *field) {
            continue;
        }
        if has_value(e, "has_one", field) {
            continue;
        }
        // `constraint = vault.authority == authority.key()` does the job by hand, and it may sit
        // on either account of the pair.
        if struct_ties(st, &e.name, field) {
            continue;
        }
        // PDA derivation over that key enforces the relationship structurally, in either
        // direction: this account derived from `field`, or `field` derived from this account.
        if mentions_word(&seeds, field) || sibling_derived_from(st, field, &e.name) {
            continue;
        }
        if let Some(f) = ix {
            if body_mentions(f, &["require_keys_eq", "require_eq", "require"], field) {
                continue;
            }
        }
        if ctx.validated_in_impl(&st.file, &st.name, field)
            || ctx.validated_in_impl(&st.file, &st.name, &e.name)
        {
            continue;
        }

        out.push(Finding {
            id: String::new(),
            rule_id: "TF-004".into(),
            title: "Account relationship not validated".into(),
            severity: HIGH,
            confidence: CONFIRMED,
            origin: "static",
            file: st.file.clone(),
            line: e.line,
            function: ix.map(|f| f.name.clone()),
            account: Some(format!("{}.{}", st.name, e.name)),
            code_evidence: src.field(&st.file, e.line),
            description: format!(
                "`{inner}` stores `{field}: Pubkey`, and `{s}` also takes an account named `{field}`, \
                 but nothing ties them together: `{}.{}` has no `has_one = {field}`, no `constraint` \
                 referencing it, and no seed derived from it.",
                st.name, e.name, inner = inner, field = field, s = st.name
            ),
            impact: format!(
                "The `{field}` account passed in need not be the one recorded in `{inner}`, so an \
                 unrelated account can act with the privileges of the recorded {field}."
            ),
            recommendation: format!("Add `has_one = {field}` to the `#[account(...)]` attribute on `{}`.", e.name),
            detection_method: "ast_rule:tf004_missing_has_one".into(),
            node_ids: vec![
                acct_id(&st.file, &st.name, &e.name),
                acct_id(&st.file, &st.name, field),
                state_id(state_file, inner),
            ]
            .into_iter()
            .chain(ix_id(ctx, ix))
            .collect(),
            cwe: Some("CWE-863"),
        });
    }
}

/// TF-006 — `close = target` where the caller picks the target.
///
/// Anchor's `close` drains the account's lamports into `target` and then zeroes it. Anchor
/// verifies nothing about `target`: if it is an `UncheckedAccount` the caller names the
/// destination, so the rent of every closed account is free to take.
///
/// Measured on `squads-protocol/v4`: this is the one real issue in that repository that both
/// the discover node and Auditware/radar located. radar also reported
/// `transaction_buffer_close.rs`, where `constraint = transaction_buffer.creator ==
/// creator.key()` sits two lines above the `close` — `struct_ties` below is exactly the
/// suppression it lacked. See docs/tool-evaluation.md.
fn tf006_close_target(
    ctx: &Ctx,
    src: &SourceCache,
    st: &AccountsStruct,
    e: &AccountEntry,
    out: &mut Vec<Finding>,
) {
    let Some(target) = value_of(e, "close") else { return };
    let target = target.trim().to_string();
    if target.is_empty() {
        return;
    }
    // Only a target declared in this very context is checkable.
    let Some(t) = st.accounts.iter().find(|a| a.name == target) else { return };

    // A signer chose to receive the rent, so nobody else can take it.
    if t.is_signer_type {
        return;
    }
    // The closed account itself names the target: `#[account(close = authority, has_one =
    // authority)]` pins the destination to a field of the state being closed, which is the
    // strongest tie there is. Measured: without this, drift's audited `ForceDeleteUser` was
    // reported — `struct_ties` misses it because `has_one = authority` names the target but
    // not the account carrying the attribute.
    if has_value(e, "has_one", &target) {
        return;
    }
    // Anchor fixes the address itself, or the struct ties the target to the closed account by
    // hand (`constraint = buffer.creator == creator.key()`).
    if is_pinned(t) || struct_ties(st, &e.name, &target) {
        return;
    }
    // A typed account is owner-checked; the rent still goes somewhere the caller picked, but
    // the destination is at least a known account of a known program. Report only the raw
    // case, which is the one an attacker can point anywhere.
    if !is_unchecked(&t.kind) {
        return;
    }
    let ix = ctx.ix_for(&st.file, &st.name);
    out.push(Finding {
        id: String::new(),
        rule_id: "TF-006".into(),
        title: "Close destination is caller-controlled".into(),
        severity: MEDIUM,
        confidence: CONFIRMED,
        origin: "static",
        file: st.file.clone(),
        line: e.line,
        function: ix.map(|f| f.name.clone()),
        account: Some(format!("{}.{}", st.name, e.name)),
        code_evidence: src.field(&st.file, e.line),
        description: format!(
            "`{}.{}` is closed with `close = {target}`, and `{target}` is `{}` with no `seeds`, \
             `address`, `has_one` or `constraint` fixing it, and it does not sign. Anchor checks \
             nothing about a close destination.",
            st.name, e.name, t.ty_raw
        ),
        impact: format!(
            "Whoever calls this instruction names `{target}`, so the rent released by closing \
             `{}` is paid to an account of the caller's choosing rather than to the party that \
             funded it.",
            e.name
        ),
        recommendation: format!(
            "Pin `{target}`: make it a `Signer`, add `address = ...`, or tie it to the closed \
             account with `has_one` or a `constraint` comparing the two keys."
        ),
        detection_method: "ast_rule:tf006_close_target".into(),
        node_ids: vec![
            acct_id(&st.file, &st.name, &e.name),
            acct_id(&st.file, &st.name, &target),
        ]
        .into_iter()
        .chain(ix_id(ctx, ix))
        .collect(),
        cwe: Some("CWE-732"),
    });
}

// TF-007 (duplicate mutable accounts) was written, measured and removed. Anchor rejects the
// case itself: `lang/syn/src/codegen/accounts/duplicate_mutable_account_keys.rs` generates the
// check, `try_accounts` runs it, and `#[account(mut, dup)]` is the opt-out. Reporting it would
// break Critical Rule 3. Measured before removal: 24 hits on drift-labs/protocol-v2, 1 on
// audited squads, 1 on the vault-safe control, 0 real. Auditware/radar still ships this
// template — see docs/tool-evaluation.md.

fn tf005_arbitrary_cpi(ctx: &Ctx, src: &SourceCache, f: &Function, out: &mut Vec<Finding>) {
    if !f.is_instruction {
        return;
    }
    let Some(cpi) = f.calls.iter().find(|c| c.is_cpi) else { return };
    let Some(ctx_ty) = f.ctx_type.as_deref() else { return };
    cpi_from_struct(ctx, src, f, ctx_ty, cpi, out);
}

/// Flags a CPI whose target program account is unchecked.
fn cpi_from_struct(
    ctx: &Ctx,
    src: &SourceCache,
    f: &Function,
    ctx_ty: &str,
    cpi: &Call,
    out: &mut Vec<Finding>,
) {
    let Some(st) = ctx.accounts_struct(&f.file, ctx_ty) else { return };
    for e in &st.accounts {
        let looks_like_program = e.name.contains("program") || e.inner_ty.is_none() && e.name.contains("target");
        if !looks_like_program || !is_unchecked(&e.kind) {
            continue;
        }
        // Suppression: `Program<'info, T>` and `address =` both pin the program id.
        if has(e, "address") || body_mentions(f, &["require_keys_eq", "require"], &e.name) {
            continue;
        }
        out.push(Finding {
            id: String::new(),
            rule_id: "TF-005".into(),
            title: "Arbitrary CPI: target program not validated".into(),
            severity: CRITICAL,
            confidence: CONFIRMED,
            origin: "static",
            file: f.file.clone(),
            line: cpi.line,
            function: Some(f.name.clone()),
            account: Some(format!("{}.{}", st.name, e.name)),
            code_evidence: src.lines(&f.file, cpi.line, 2),
            description: format!(
                "`{}` performs a CPI via `{}` while its target program account `{}.{}` is a `{}` with \
                 no `address` constraint and no key comparison in the body.",
                f.name, cpi.callee, st.name, e.name, e.kind
            ),
            impact: "A caller can point the invocation at a program they wrote. It executes with this \
                     program's signer seeds and account permissions, allowing full theft of any \
                     account the instruction passes along."
                .into(),
            recommendation: format!(
                "Type it as `Program<'info, T>`, or add `#[account(address = <expected_program_id>)]` to `{}`.",
                e.name
            ),
            detection_method: "ast_rule:tf005_unchecked_cpi_target".into(),
            node_ids: vec![
                cpi_id(&f.file, &f.name, cpi.line),
                acct_id(&st.file, &st.name, &e.name),
            ]
            .into_iter()
            .chain(ix_id(ctx, Some(f)))
            .collect(),
            cwe: Some("CWE-829"),
        });
    }
}

// ---------------------------------------------------------------- helpers

fn has(e: &AccountEntry, key: &str) -> bool {
    e.constraints.iter().any(|c| c.key == key)
}

fn value_of(e: &AccountEntry, key: &str) -> Option<String> {
    e.constraints
        .iter()
        .find(|c| c.key == key)
        .and_then(|c| c.value.clone())
}

/// A struct may repeat a key (`has_one = maker, has_one = token_mint_a`), so every
/// occurrence must be checked, not just the first.
fn has_value(e: &AccountEntry, key: &str, want: &str) -> bool {
    e.constraints
        .iter()
        .filter(|c| c.key == key)
        .filter_map(|c| c.value.as_deref())
        .any(|v| v.replace(' ', "") == want)
}

/// True when Anchor derives or pins the account address through a constraint family.
fn is_address_derived(e: &AccountEntry) -> bool {
    e.constraints
        .iter()
        .any(|c| DERIVED_PREFIXES.iter().any(|p| c.key.starts_with(p)))
}

/// Method calls that appear in seed expressions without making the address dynamic.
const SEED_METHODS: [&str; 10] = [
    "as_ref", "as_bytes", "as_slice", "to_le_bytes", "to_be_bytes", "to_bytes", "unwrap", "into",
    "borrow", "iter",
];

/// True when every seed is a literal or a const, so the type has exactly one possible address.
/// A unique account cannot be swapped for another of its type, which is the risk `seeds` guards
/// against. Seeds that mix in an account key or an instruction argument address many accounts,
/// and there the guard matters.
/// shortcut: a program that also creates this type at a non-PDA address would defeat this,
/// revisit if a real repo does that.
fn seeds_are_constant(seeds: &str) -> bool {
    let mut bare = String::with_capacity(seeds.len());
    let mut chars = seeds.chars();
    let mut in_str = false;
    while let Some(c) = chars.next() {
        if in_str {
            match c {
                '\\' => {
                    chars.next();
                }
                '"' => in_str = false,
                _ => {}
            }
            continue;
        }
        if c == '"' {
            in_str = true;
            continue;
        }
        bare.push(c);
    }
    for w in bare.split(|c: char| !(c.is_alphanumeric() || c == '_')) {
        if w.is_empty() || w == "b" {
            continue;
        }
        if w.starts_with(|c: char| c.is_ascii_digit()) {
            continue;
        }
        if w.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_') {
            continue;
        }
        if SEED_METHODS.contains(&w) {
            continue;
        }
        return false;
    }
    true
}

fn is_ident_byte(c: u8) -> bool {
    c == b'_' || c.is_ascii_alphanumeric()
}

/// `contains` would match `admin` inside `admin_hot_wallet`, which silently suppresses findings.
fn mentions_word(hay: &str, word: &str) -> bool {
    let b = hay.as_bytes();
    hay.match_indices(word).any(|(i, _)| {
        let before = i == 0 || !is_ident_byte(b[i - 1]);
        let j = i + word.len();
        before && (j >= b.len() || !is_ident_byte(b[j]))
    })
}

/// True when any constraint in the struct names both accounts. Anchor code often validates a
/// relationship from the other side (`constraint = admin.key() == state.admin` sits on `admin`,
/// not on `state`), so looking only at this field's constraints misses real validation.
fn struct_ties(st: &AccountsStruct, a: &str, b: &str) -> bool {
    st.accounts
        .iter()
        .flat_map(|x| x.constraints.iter())
        .any(|c| {
            matches!(c.key.as_str(), "constraint" | "has_one")
                && mentions_word(&c.raw, a)
                && mentions_word(&c.raw, b)
        })
}

/// True when the account's address is fixed by Anchor rather than chosen by the caller.
fn is_pinned(e: &AccountEntry) -> bool {
    e.is_init
        || has(e, "seeds")
        || has(e, "address")
        || has(e, "has_one")
        || has(e, "owner")
        || has(e, "zero")
        || is_address_derived(e)
}

/// True when every account the instruction writes is address-pinned. The caller then has no
/// freedom in what it passes, so needing no signature is a design choice (permissionless rent
/// reclamation, cranks) rather than a missing authorization check.
fn all_writes_pinned(st: &AccountsStruct) -> bool {
    let mut any = false;
    for a in st.accounts.iter().filter(|a| a.is_mut) {
        any = true;
        if !is_pinned(a) {
            return false;
        }
    }
    any
}

/// True when some account in the struct signs AND its identity is pinned against program state
/// (`has_one = admin` on a state account, or `constraint = admin.key() == state.admin`).
/// Reaching the instruction then requires the program's own authority, so an outsider cannot
/// substitute accounts at all, and a mismatch is the authority's own mistake rather than an
/// attack. shortcut: does not check that the pinned field really holds an authority, upgrade
/// when a repo pins a signer to an unprivileged field.
fn struct_is_authority_gated(st: &AccountsStruct) -> bool {
    let signers: Vec<&str> = st
        .accounts
        .iter()
        .filter(|a| a.is_signer_type || a.constraints.iter().any(|c| c.key == "signer"))
        .map(|a| a.name.as_str())
        .collect();
    if signers.is_empty() {
        return false;
    }
    st.accounts
        .iter()
        .flat_map(|a| a.constraints.iter())
        .any(|c| {
            matches!(c.key.as_str(), "has_one" | "constraint")
                && signers.iter().any(|sg| mentions_word(&c.raw, sg))
        })
}

/// True when this account carries a `constraint` that names another account of the struct.
/// `constraint = is_stats_for_user(&user, &user_stats)?` validates the pair inside a helper we
/// cannot read, so claiming the relationship is unvalidated would be a guess.
fn has_opaque_pair_constraint(st: &AccountsStruct, e: &AccountEntry) -> bool {
    e.constraints.iter().filter(|c| c.key == "constraint").any(|c| {
        st.accounts
            .iter()
            .any(|a| a.name != e.name && mentions_word(&c.raw, &a.name))
    })
}

/// True when the sibling account named `field` is a PDA derived from `owner` — the relationship
/// is enforced structurally, just from the other side.
fn sibling_derived_from(st: &AccountsStruct, field: &str, owner: &str) -> bool {
    st.accounts
        .iter()
        .filter(|a| a.name == field)
        .filter_map(|a| value_of(a, "seeds"))
        .any(|sd| mentions_word(&sd, owner))
}

/// `zero` requires a freshly zeroed account, so like `init` there is nothing to relate it to yet.
fn is_fresh(e: &AccountEntry) -> bool {
    e.is_init || has(e, "zero")
}

fn is_unchecked(kind: &str) -> bool {
    matches!(kind, "AccountInfo" | "UncheckedAccount")
}

fn is_authority_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    AUTHORITY_WORDS.iter().any(|w| n.contains(w))
}

fn is_infra(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    INFRA_NAMES.iter().any(|w| n == *w || n.ends_with("_program"))
}

/// True when the function body validates `subject` through one of `needles`
/// (a `require!`-family macro or a direct call).
fn body_mentions(f: &Function, needles: &[&str], subject: &str) -> bool {
    f.macros
        .iter()
        .any(|m| m.raw.contains(subject) && needles.iter().any(|n| m.raw.contains(n) || m.name.contains(n)))
        || f.calls
            .iter()
            .any(|c| needles.iter().any(|n| c.callee.contains(n)) && c.callee.contains(subject))
}

fn compact(s: &str) -> String {
    s.replace(" . ", ".").replace(" (", "(").replace(" )", ")").replace(" ,", ",")
}

// Node ids follow docs/graph-schema.md — they are the join key across graph, findings and report.
fn acct_id(file: &str, st: &str, field: &str) -> String {
    format!("acct:{file}::{st}.{field}")
}
fn pda_id(file: &str, st: &str, field: &str) -> String {
    format!("pda:{file}::{st}.{field}")
}
fn auth_id(file: &str, st: &str, field: &str) -> String {
    format!("auth:{file}::{st}.{field}")
}
fn state_id(file: &str, name: &str) -> String {
    format!("state:{file}::{name}")
}
fn cpi_id(file: &str, func: &str, line: usize) -> String {
    format!("cpi:{file}::{func}@{line}")
}
fn ix_id(ctx: &Ctx, f: Option<&Function>) -> Option<String> {
    let f = f?;
    let program = f.program.as_deref().or(ctx.program)?;
    Some(format!("ix:{program}::{}", f.name))
}

/// Reads source lines on demand for `code_evidence`. Only findings need them, so there are few reads.
struct SourceCache<'a> {
    root: &'a Path,
}

impl<'a> SourceCache<'a> {
    fn new(root: &'a Path) -> Self {
        SourceCache { root }
    }

    fn read(&self, file: &str) -> Option<Vec<String>> {
        std::fs::read_to_string(self.root.join(file))
            .ok()
            .map(|s| s.lines().map(|l| l.to_string()).collect())
    }

    fn lines(&self, file: &str, line: usize, before: usize) -> String {
        let Some(lines) = self.read(file) else { return String::new() };
        let start = line.saturating_sub(before + 1);
        let end = line.min(lines.len());
        lines[start..end].join("\n")
    }

    /// True when the field carries a `/// CHECK:` comment. Anchor refuses to compile an
    /// unchecked account without one, so it is the author stating the account is validated
    /// elsewhere. The claim cannot be verified here, but a documented decision is not an
    /// oversight and must not be reported as confirmed.
    fn has_check_doc(&self, file: &str, line: usize) -> bool {
        let Some(lines) = self.read(file) else { return false };
        if line == 0 || line > lines.len() {
            return false;
        }
        let mut i = line - 1;
        while i > 0 {
            i -= 1;
            let l = lines[i].trim();
            if l.is_empty() || l.ends_with('{') {
                break;
            }
            if l.starts_with("//") {
                if l.to_ascii_uppercase().contains("CHECK") {
                    return true;
                }
                continue;
            }
            // The previous field's own declaration closes this field's comment window.
            if l.starts_with("pub ") || (l.ends_with(',') && l.contains(':') && !l.contains('=')) {
                break;
            }
        }
        false
    }

    /// An account field plus the `#[account(...)]` attribute above it, however many lines it spans.
    fn field(&self, file: &str, line: usize) -> String {
        let Some(lines) = self.read(file) else { return String::new() };
        if line == 0 || line > lines.len() {
            return String::new();
        }
        let idx = line - 1;
        let mut start = idx;
        let mut i = idx;
        while i > 0 && idx - i < 12 {
            let prev = lines[i - 1].trim();
            if prev.is_empty()
                || prev.ends_with('{')
                || prev.ends_with(';')
                || prev.starts_with("pub ")
                || prev.starts_with("///")
            {
                break;
            }
            i -= 1;
            start = i;
            if prev.starts_with("#[") {
                break;
            }
        }
        lines[start..=idx].join("\n")
    }
}
