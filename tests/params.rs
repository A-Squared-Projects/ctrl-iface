//! `Params`: the `key=value` tail most of the richer commands take.
//!
//! Four modules build their commands through this, so its edges are the
//! edges of DPP, NAN, PR and P2P at once - a stray separator here is a
//! malformed command in all of them.

use ctrl_iface::Params;

#[test]
fn a_command_with_no_parameters_has_no_trailing_space() {
    // `DPP_LISTEN ` and `DPP_LISTEN` are different commands to a parser
    // that compares the whole buffer
    assert_eq!(Params::new().command("DPP_STOP_LISTEN"), "DPP_STOP_LISTEN");
    assert!(Params::new().is_empty());
}

#[test]
fn parameters_are_separated_by_one_space_and_emitted_in_call_order() {
    // Order is not cosmetic: several of these parsers read a field by
    // searching for its name and take what follows to the next space, and
    // at least one takes the rest of the command
    let params = Params::new().set("a", 1).set("b", "two").set("c", 3);
    assert_eq!(params.as_str(), "a=1 b=two c=3");
    assert_eq!(params.command("VERB"), "VERB a=1 b=two c=3");
    assert_eq!(params.to_string(), "a=1 b=two c=3");
}

#[test]
fn a_positional_first_argument_comes_before_the_parameters() {
    let params = Params::new().set("go_intent", 7);
    assert_eq!(
        params.command_with("P2P_CONNECT", "02:00:00:00:01:00"),
        "P2P_CONNECT 02:00:00:00:01:00 go_intent=7"
    );
    // and still no trailing space where there is nothing to add
    assert_eq!(
        Params::new().command_with("P2P_CONNECT", "02:00:00:00:01:00"),
        "P2P_CONNECT 02:00:00:00:01:00"
    );
}

#[test]
fn a_bare_token_is_its_own_value() {
    // `auth` and `responder` in NAN, `persistent` and `join` in P2P: the
    // daemon compares the whole token, so there is nothing for an `=`
    let params = Params::new()
        .flag("persistent")
        .flag_if("join", true)
        .flag_if("auth", false)
        .set("go_intent", 1);
    assert_eq!(params.as_str(), "persistent join go_intent=1");
}

#[test]
fn a_bare_token_can_be_a_number_because_one_command_needs_it() {
    // `P2P_FIND 5 type=social` - the duration is positional and comes
    // before the named parameters, so it is a token rather than a pair
    let params = Params::new().maybe_flag(Some(5)).set("type", "social");
    assert_eq!(params.command("P2P_FIND"), "P2P_FIND 5 type=social");
    assert_eq!(
        Params::new()
            .maybe_flag(None::<u32>)
            .set("type", "social")
            .command("P2P_FIND"),
        "P2P_FIND type=social"
    );
}

#[test]
fn a_parameter_with_nothing_to_say_is_left_out_rather_than_sent_empty() {
    // `freq=` with nothing after it is accepted by several of these
    // parsers and fails the exchange later, with no event and no log line
    let params = Params::new()
        .maybe("freq", Some(2412))
        .maybe("chan", None::<u32>);
    assert_eq!(params.as_str(), "freq=2412");
}
