use super::update_player_facing;
use crate::combat::components::intent::{AttackType, XAxis, YAxis};
use crate::combat::components::{Action, Command, Facing, Intent, State};

#[test]
fn horizontal_movement_turns_idle_and_moving_fighters() {
    for action in [
        Action::Idle,
        Action::Move {
            x: XAxis::Centre,
            y: YAxis::Up,
        },
    ] {
        for (x, direction, expected) in [
            (XAxis::Left, Facing::Right, Facing::Left),
            (XAxis::Right, Facing::Left, Facing::Right),
        ] {
            let intent = Intent {
                command: Command::Move {
                    x,
                    y: YAxis::Centre,
                },
            };
            let mut state = State {
                action: action.clone(),
                direction,
                ..State::default()
            };

            update_player_facing(&intent, &mut state);

            assert_eq!(state.direction, expected);
        }
    }
}

#[test]
fn vertical_movement_preserves_facing() {
    let intent = Intent {
        command: Command::Move {
            x: XAxis::Centre,
            y: YAxis::Up,
        },
    };
    let mut state = State {
        direction: Facing::Left,
        ..State::default()
    };

    update_player_facing(&intent, &mut state);

    assert_eq!(state.direction, Facing::Left);
}

#[test]
fn horizontal_movement_does_not_turn_an_attacking_fighter() {
    let intent = Intent {
        command: Command::Move {
            x: XAxis::Left,
            y: YAxis::Centre,
        },
    };
    let mut state = State {
        action: Action::Attack(AttackType::Swing),
        direction: Facing::Right,
        ..State::default()
    };

    update_player_facing(&intent, &mut state);

    assert_eq!(state.direction, Facing::Right);
}
