extern crate my_macro;

my_macro::make_answer!();

#[derive(my_macro::HelloMacro)]
struct Widget;

fn main() {
    println!("proc_macro: answer={} widget={}", answer(), Widget::hello_name());
}
