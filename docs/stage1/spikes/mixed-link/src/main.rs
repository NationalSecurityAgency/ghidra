use std::os::raw::c_int;

extern "C" {
    fn add(a: c_int, b: c_int) -> c_int;
}

fn main() {
    let r = unsafe { add(2, 3) };
    println!("add(2,3) = {}", r);
    assert_eq!(r, 5);
}
