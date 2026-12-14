use super::try_action;
use crate::combat::components::intent::{AttackType, DefendType, XAxis, YAxis};
use crate::combat::components::{Action, Command, DaggersInventory, State};

fn state_with_counters(action: Action) -> State {
    State {
        action,
        length: 9,
        ticks: 4,
        ..State::default()
    }
}

#[test]
fn idle_and_moving_fighters_can_start_an_attack() {
    for action in [
        Action::Idle,
        Action::Move {
            x: XAxis::Right,
            y: YAxis::Centre,
        },
    ] {
        let mut state = state_with_counters(action);

        try_action(Command::Attack(AttackType::Swing), &mut state, None);

        assert_eq!(state.action, Action::Attack(AttackType::Swing));
        assert_eq!((state.length, state.ticks), (0, 0));
    }
}

#[test]
fn attacking_fighter_cannot_restart_or_defend() {
    let mut state = state_with_counters(Action::Attack(AttackType::Swing));

    for command in [
        Command::Attack(AttackType::Swing),
        Command::Defend(DefendType::Block),
    ] {
        try_action(command, &mut state, None);

        assert_eq!(state.action, Action::Attack(AttackType::Swing));
        assert_eq!((state.length, state.ticks), (9, 4));
    }
}

#[test]
fn throwing_a_dagger_consumes_one() {
    let mut state = state_with_counters(Action::Idle);
    let mut inventory = DaggersInventory { count: 2, max: 2 };

    try_action(
        Command::Attack(AttackType::ThrowDagger),
        &mut state,
        Some(&mut inventory),
    );

    assert_eq!(state.action, Action::Attack(AttackType::ThrowDagger));
    assert_eq!((state.length, state.ticks), (0, 0));
    assert_eq!(inventory.count, 1);
}
