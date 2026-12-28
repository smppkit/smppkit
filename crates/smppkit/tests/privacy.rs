use smppkit::privacy::mask_number;

#[test]
fn end_of_the_number_is_masked() {
    for (digits, expected) in [
        (0, "+33612345678"),
        (1, "+3361234567X"),
        (5, "+336123XXXXX"),
        (10, "+3XXXXXXXXXX"),
        (11, "+XXXXXXXXXXX"),
        (12, "+XXXXXXXXXXX"),
        (usize::MAX, "+XXXXXXXXXXX"),
    ] {
        assert_eq!(mask_number("+33612345678", digits), expected, "{digits}");
    }
}

#[test]
fn separators_do_not_count_as_digits() {
    assert_eq!(mask_number("+33 6 12-34", 5), "+33 X XX-XX");
}

#[test]
fn sender_names_are_kept() {
    for name in ["", "MyShop", "Shop24", "Café", "Info123456"] {
        assert_eq!(mask_number(name, 5), name);
    }
}

/// Letters around a long number do not reveal it.
#[test]
fn numbers_with_letters_are_masked() {
    assert_eq!(mask_number("Info1234567", 5), "Info12XXXXX");
    assert_eq!(
        mask_number("33612345678/TYPE=PLMN", 5),
        "336123XXXXX/TYPE=PLMN"
    );
}
