//! syn-based extraction: Anchor programs, account contexts, constraints, call graph.
use crate::model::*;
use proc_macro2::{TokenStream, TokenTree};
use quote::ToTokens;
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{
    Attribute, Expr, Fields, File, GenericArgument, Item, ItemFn, ItemMod, ItemStruct, Meta,
    PathArguments, ReturnType, Token, Type,
};

pub struct Out<'a> {
    pub file: String,
    pub analysis: &'a mut Analysis,
}

pub fn file(out: &mut Out, src: &str) -> Result<(), String> {
    let parsed: File = syn::parse_file(src).map_err(|e| e.to_string())?;
    items(out, &parsed.items, "");
    Ok(())
}

fn items(out: &mut Out, items: &[Item], module_path: &str) {
    for item in items {
        match item {
            Item::Struct(s) => struct_item(out, s),
            Item::Fn(f) => {
                let func = function(out, f, module_path, None);
                out.analysis.functions.push(func);
            }
            Item::Mod(m) => mod_item(out, m, module_path),
            Item::Macro(m) => {
                if last_seg(&m.mac.path) == "declare_id" {
                    if let Some(id) = first_str_lit(m.mac.tokens.clone()) {
                        out.analysis
                            .programs
                            .iter_mut()
                            .for_each(|p| { p.program_id.get_or_insert(id.clone()); });
                        // declare_id! may precede the #[program] mod; stash it for later.
                        PENDING_ID.with(|c| *c.borrow_mut() = Some(id));
                    }
                }
            }
            Item::Impl(i) => {
                for ii in &i.items {
                    if let syn::ImplItem::Fn(f) = ii {
                        let as_fn = ItemFn {
                            attrs: f.attrs.clone(),
                            vis: f.vis.clone(),
                            sig: f.sig.clone(),
                            block: Box::new(f.block.clone()),
                        };
                        let mut func = function(out, &as_fn, module_path, None);
                        func.impl_type = impl_self_name(&i.self_ty);
                        out.analysis.functions.push(func);
                    }
                }
            }
            _ => {}
        }
    }
}

thread_local! {
    static PENDING_ID: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

fn mod_item(out: &mut Out, m: &ItemMod, module_path: &str) {
    let name = m.ident.to_string();
    let path = if module_path.is_empty() { name.clone() } else { format!("{module_path}::{name}") };
    let is_program = has_attr(&m.attrs, "program");

    let Some((_, inner)) = &m.content else { return };

    if !is_program {
        items(out, inner, &path);
        return;
    }

    let mut instructions = Vec::new();
    for item in inner {
        match item {
            Item::Fn(f) => {
                let func = function(out, f, &path, Some(name.clone()));
                instructions.push(func.name.clone());
                out.analysis.functions.push(func);
            }
            other => items(out, std::slice::from_ref(other), &path),
        }
    }
    out.analysis.programs.push(ProgramInfo {
        name,
        file: out.file.clone(),
        line: m.span().start().line,
        program_id: PENDING_ID.with(|c| c.borrow().clone()),
        instructions,
    });
}

fn struct_item(out: &mut Out, s: &ItemStruct) {
    let name = s.ident.to_string();
    let line = s.ident.span().start().line;

    if has_derive(&s.attrs, "Accounts") {
        let mut accounts = Vec::new();
        if let Fields::Named(named) = &s.fields {
            for f in &named.named {
                accounts.push(account_entry(f));
            }
        }
        out.analysis.accounts_structs.push(AccountsStruct {
            name,
            file: out.file.clone(),
            line,
            accounts,
        });
        return;
    }

    // `#[account]` on a struct (not a field) declares on-chain state.
    if s.attrs.iter().any(|a| attr_name(a) == "account") {
        let fields = match &s.fields {
            Fields::Named(named) => named
                .named
                .iter()
                .map(|f| Field {
                    name: f.ident.as_ref().map(|i| i.to_string()).unwrap_or_default(),
                    ty: ty_string(&f.ty),
                })
                .collect(),
            _ => Vec::new(),
        };
        out.analysis.state_accounts.push(StateAccount {
            name,
            file: out.file.clone(),
            line,
            fields,
        });
    }
}

fn account_entry(f: &syn::Field) -> AccountEntry {
    let (kind, inner_ty) = classify_ty(&f.ty);
    let attrs: Vec<&Attribute> = f.attrs.iter().filter(|a| attr_name(a) == "account").collect();
    let constraints: Vec<Constraint> = attrs.iter().flat_map(|a| constraints_of(a)).collect();
    AccountEntry {
        name: f.ident.as_ref().map(|i| i.to_string()).unwrap_or_default(),
        // A field's own span starts at its attributes; the ident is the declaration line.
        line: f.ident.as_ref().map(|i| i.span().start().line).unwrap_or_else(|| f.span().start().line),
        ty_raw: ty_string(&f.ty),
        is_signer_type: kind == "Signer",
        is_mut: constraints.iter().any(|c| c.key == "mut"),
        is_init: constraints.iter().any(|c| c.key == "init" || c.key == "init_if_needed"),
        has_account_attr: !attrs.is_empty(),
        kind,
        inner_ty,
        constraints,
    }
}

fn function(out: &Out, f: &ItemFn, module_path: &str, program: Option<String>) -> Function {
    let mut collector = Body::default();
    collector.visit_block(&f.block);

    let mut params = Vec::new();
    let mut ctx_type = None;
    for arg in &f.sig.inputs {
        if let syn::FnArg::Typed(pt) = arg {
            let name = pt.pat.to_token_stream().to_string();
            let ty = ty_string(&pt.ty);
            if ctx_type.is_none() {
                if let (k, Some(inner)) = classify_ty(&pt.ty) {
                    if k == "Context" {
                        ctx_type = Some(inner);
                    }
                }
            }
            params.push(Field { name, ty });
        }
    }

    Function {
        name: f.sig.ident.to_string(),
        file: out.file.clone(),
        line: f.sig.ident.span().start().line,
        end_line: f.block.span().end().line,
        module_path: module_path.to_string(),
        impl_type: None,
        is_instruction: program.is_some(),
        program,
        ctx_type,
        params,
        return_ty: match &f.sig.output {
            ReturnType::Default => None,
            ReturnType::Type(_, t) => Some(ty_string(t)),
        },
        calls: collector.calls,
        macros: collector.macros,
        account_reads: collector.account_reads,
    }
}

#[derive(Default)]
struct Body {
    calls: Vec<Call>,
    macros: Vec<MacroUse>,
    account_reads: Vec<String>,
}

impl<'ast> Visit<'ast> for Body {
    // `require!(..)ok;` in statement position is Stmt::Macro, not Expr::Macro — both must be seen.
    fn visit_stmt(&mut self, s: &'ast syn::Stmt) {
        if let syn::Stmt::Macro(m) = s {
            self.macros.push(MacroUse {
                name: last_seg(&m.mac.path),
                line: m.span().start().line,
                raw: truncate(&m.mac.tokens.to_token_stream().to_string(), 300),
            });
        }
        syn::visit::visit_stmt(self, s);
    }

    fn visit_expr(&mut self, e: &'ast Expr) {
        match e {
            Expr::Call(c) => {
                let callee = match &*c.func {
                    Expr::Path(p) => p.path.to_token_stream().to_string().replace(' ', ""),
                    other => other.to_token_stream().to_string().replace(' ', ""),
                };
                self.calls.push(Call {
                    line: c.span().start().line,
                    is_cpi: is_cpi(&callee),
                    callee,
                });
            }
            Expr::MethodCall(m) => {
                let callee = m.method.to_string();
                self.calls.push(Call {
                    line: m.span().start().line,
                    is_cpi: is_cpi(&callee),
                    callee,
                });
            }
            Expr::Macro(m) => {
                let raw = m.mac.tokens.to_token_stream().to_string();
                self.macros.push(MacroUse {
                    name: last_seg(&m.mac.path),
                    line: m.span().start().line,
                    raw: truncate(&raw, 300),
                });
            }
            Expr::Field(f) => {
                // `ctx.accounts.vault` — which accounts an instruction actually touches.
                let s = f.to_token_stream().to_string().replace(' ', "");
                if let Some(rest) = s.split("ctx.accounts.").nth(1) {
                    let name: String = rest
                        .chars()
                        .take_while(|c| c.is_alphanumeric() || *c == '_')
                        .collect();
                    if !name.is_empty() && !self.account_reads.contains(&name) {
                        self.account_reads.push(name);
                    }
                }
            }
            _ => {}
        }
        syn::visit::visit_expr(self, e);
    }
}

/// shortcut: name-based CPI detection, not resolved call targets. Upgrade when a rule needs the callee's crate.
fn is_cpi(callee: &str) -> bool {
    let c = callee.to_ascii_lowercase();
    c.contains("invoke") || c.contains("::cpi::") || c.contains("cpicontext")
}

// ---- attribute / token helpers ----

fn attr_name(a: &Attribute) -> String {
    last_seg(a.path())
}

fn last_seg(p: &syn::Path) -> String {
    p.segments.last().map(|s| s.ident.to_string()).unwrap_or_default()
}

fn has_attr(attrs: &[Attribute], name: &str) -> bool {
    attrs.iter().any(|a| attr_name(a) == name)
}

fn has_derive(attrs: &[Attribute], name: &str) -> bool {
    attrs.iter().filter(|a| attr_name(a) == "derive").any(|a| {
        a.parse_args_with(Punctuated::<syn::Path, Token![,]>::parse_terminated)
            .map(|paths| paths.iter().any(|p| last_seg(p) == name))
            .unwrap_or(false)
    })
}

/// Split `#[account(mut, seeds = [...], bump = x)]` into constraints.
/// Commas inside `[...]`/`(...)` are not separators because syn keeps each group as one TokenTree.
fn constraints_of(a: &Attribute) -> Vec<Constraint> {
    let tokens = match &a.meta {
        Meta::List(l) => l.tokens.clone(),
        // Bare `#[account]` on a field carries no constraints.
        _ => return Vec::new(),
    };
    let mut segments: Vec<Vec<TokenTree>> = vec![Vec::new()];
    for t in tokens {
        if let TokenTree::Punct(p) = &t {
            if p.as_char() == ',' {
                segments.push(Vec::new());
                continue;
            }
        }
        segments.last_mut().unwrap().push(t);
    }

    segments
        .into_iter()
        .filter(|s| !s.is_empty())
        .map(|seg| {
            let raw = TokenStream::from_iter(seg.clone()).to_string();
            // The first `=` is the key/value separator; `==` inside `constraint = a == b` comes later.
            let eq = seg.iter().position(|t| matches!(t, TokenTree::Punct(p) if p.as_char() == '='));
            match eq {
                Some(i) => Constraint {
                    key: TokenStream::from_iter(seg[..i].to_vec()).to_string().replace(' ', ""),
                    // `has_one = multisig @ MultisigError::X` attaches a custom error. The error is
                    // not part of the value, and leaving it in made every `has_one` comparison fail.
                    value: Some(
                        TokenStream::from_iter(
                            seg[i + 1..]
                                .iter()
                                .take_while(|t| !matches!(t, TokenTree::Punct(p) if p.as_char() == '@'))
                                .cloned()
                                .collect::<Vec<_>>(),
                        )
                        .to_string(),
                    ),
                    raw,
                },
                None => Constraint {
                    key: TokenStream::from_iter(seg).to_string().replace(' ', ""),
                    value: None,
                    raw,
                },
            }
        })
        .collect()
}

/// `MultisigConfig<'info>` is the struct `MultisigConfig`; generics are noise here.
fn impl_self_name(t: &Type) -> Option<String> {
    match t {
        Type::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
        _ => None,
    }
}

fn first_str_lit(ts: TokenStream) -> Option<String> {
    ts.into_iter().find_map(|t| match t {
        TokenTree::Literal(l) => Some(l.to_string().trim_matches('"').to_string()),
        _ => None,
    })
}

fn ty_string(t: &Type) -> String {
    compact(&t.to_token_stream().to_string())
}

/// `to_token_stream()` separates every token, giving `Account < 'info , Vault >`.
/// Reports and tooltips show this verbatim, so normalise it back to how it was written.
fn compact(s: &str) -> String {
    s.replace(" ,", ",")
        .replace(" < ", "<")
        .replace(" <", "<")
        .replace("< ", "<")
        .replace(" > ", ">")
        .replace(" >", ">")
        .replace("> ", ">")
        .replace(" :: ", "::")
        .replace(":: ", "::")
        .replace(" ::", "::")
        .replace("& ", "&")
        .replace("' ", "'")
}

/// Returns (outer kind, inner type). `Box<Account<'info, Vault>>` -> ("Account", Some("Vault")).
fn classify_ty(t: &Type) -> (String, Option<String>) {
    let Type::Path(tp) = t else {
        return (ty_string(t), None);
    };
    let Some(seg) = tp.path.segments.last() else {
        return (ty_string(t), None);
    };
    let ident = seg.ident.to_string();

    let generics: Vec<&GenericArgument> = match &seg.arguments {
        PathArguments::AngleBracketed(ab) => ab.args.iter().collect(),
        _ => Vec::new(),
    };
    let inner_types: Vec<&Type> = generics
        .iter()
        .filter_map(|g| match g {
            GenericArgument::Type(ty) => Some(ty),
            _ => None,
        })
        .collect();

    // Wrappers carry no Anchor meaning of their own — look through them.
    if matches!(ident.as_str(), "Box" | "Option" | "Vec") {
        if let Some(first) = inner_types.first() {
            return classify_ty(first);
        }
    }

    let inner = inner_types.last().map(|t| ty_string(t));
    (ident, inner)
}

fn truncate(s: &str, n: usize) -> String {
    match s.char_indices().nth(n) {
        None => s.to_string(),
        Some((i, _)) => format!("{}…", &s[..i]),
    }
}
