#[test]
fn test_arithmetic() {
    assert_eq!(2 + 2, 4);
}

#[test]
fn test_string_and_vec() {
    let v: Vec<String> = (1..=3).map(|i| format!("n{}", i)).collect();
    assert_eq!(v.join("-"), "n1-n2-n3");
}

#[test]
#[should_panic(expected = "boom")]
fn test_expected_panic() {
    panic!("boom");
}
