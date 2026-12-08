use super::*;

#[test]
fn the_review_is_honest_about_what_is_missing() {
    let items = checklist();
    assert_eq!(count(&items, Status::Done), 9);
    assert_eq!(count(&items, Status::Partial), 3);
    assert_eq!(count(&items, Status::Missing), 6);
    assert!(!production_ready(&items));
}

#[test]
fn only_a_complete_review_is_ready() {
    let mut items = checklist();
    for item in &mut items {
        item.status = Status::Done;
    }
    assert!(production_ready(&items));
    items[0].status = Status::Partial;
    assert!(!production_ready(&items));
}

#[test]
fn rough_time_runs_every_call() {
    let mut calls = 0;
    rough_time(50, || calls += 1);
    assert_eq!(calls, 50);
}
