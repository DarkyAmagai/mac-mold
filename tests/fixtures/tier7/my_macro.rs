extern crate proc_macro;
use proc_macro::TokenStream;

#[proc_macro]
pub fn make_answer(_item: TokenStream) -> TokenStream {
    "fn answer() -> i32 { 4242 }".parse().unwrap()
}

#[proc_macro_derive(HelloMacro)]
pub fn derive_hello(input: TokenStream) -> TokenStream {
    // Minimal parser: find identifier after `struct`
    let mut tokens = input.into_iter();
    let mut struct_name = String::from("Unknown");
    while let Some(tok) = tokens.next() {
        if tok.to_string() == "struct" {
            if let Some(name_tok) = tokens.next() {
                struct_name = name_tok.to_string();
                break;
            }
        }
    }
    format!(
        "impl {name} {{ pub fn hello_name() -> &'static str {{ \"{name}\" }} }}",
        name = struct_name
    )
    .parse()
    .unwrap()
}
