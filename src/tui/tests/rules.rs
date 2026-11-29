use super::*;

fn render(app: &App, width: u16, height: u16) -> Terminal<TestBackend> {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal.draw(|f| app.draw(f)).unwrap();
    terminal
}

fn settle_rules(app: &mut App) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while app.job.is_some() || app.rules_page.has_background_work() {
        app.drain();
        assert!(Instant::now() < deadline, "rules task timed out");
        thread::sleep(Duration::from_millis(5));
    }
}

fn key(app: &mut App, code: KeyCode) {
    app.key(KeyEvent::new(code, KeyModifiers::NONE));
}

fn ctrl_key(app: &mut App, code: KeyCode) {
    app.key(KeyEvent::new(code, KeyModifiers::CONTROL));
}

const VALID_RULE: &str = r#"rule hit_sentinel { strings: $a = "TUI_YARA_SENTINEL" condition: $a }"#;
const ALT_RULE: &str = r#"rule hit_second { strings: $b = "TUI_YARA_SECOND" condition: $b }"#;
const BROKEN_RULE: &str = r#"rule broken { condition: unknown_identifier }"#;

#[test]
fn rules_page_navigation_preserves_existing_keys_and_cycles() {
    let mut app = app();
    assert_eq!(
        Command::from_key(Page::Assets, KeyCode::Char('1')),
        Some(Command::PageAssets)
    );
    assert_eq!(
        Command::from_key(Page::Assets, KeyCode::F(2)),
        Some(Command::PageAssets)
    );
    assert_eq!(
        Command::from_key(Page::Assets, KeyCode::Char('2')),
        Some(Command::PageAnalysis)
    );
    assert_eq!(
        Command::from_key(Page::Assets, KeyCode::F(3)),
        Some(Command::PageAnalysis)
    );
    assert_eq!(
        Command::from_key(Page::Assets, KeyCode::Char('3')),
        Some(Command::Cache)
    );
    assert_eq!(
        Command::from_key(Page::Assets, KeyCode::F(4)),
        Some(Command::Cache)
    );
    assert_eq!(
        Command::from_key(Page::Assets, KeyCode::Char('4')),
        Some(Command::PageRules)
    );

    key(&mut app, KeyCode::Char('1'));
    assert_eq!(app.page, Page::Assets);
    key(&mut app, KeyCode::Char('4'));
    settle_rules(&mut app);
    assert_eq!(app.page, Page::Rules);
    key(&mut app, KeyCode::F(3));
    assert_eq!(app.page, Page::Analysis);
    key(&mut app, KeyCode::F(4));
    assert_eq!(app.page, Page::Cache);

    ctrl_key(&mut app, KeyCode::Right);
    settle_rules(&mut app);
    assert_eq!(app.page, Page::Rules);
    ctrl_key(&mut app, KeyCode::Right);
    assert_eq!(app.page, Page::Assets);
    ctrl_key(&mut app, KeyCode::Left);
    settle_rules(&mut app);
    assert_eq!(app.page, Page::Rules);
}

#[test]
fn rules_page_renders_empty_list_error_and_narrow_screen() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = App::new(
        None,
        dir.path().join("symbols"),
        dir.path().join("cache"),
        Settings::default(),
    );
    app.switch_page(Page::Rules);
    settle_rules(&mut app);

    // Empty state shows how to import.
    let empty_term = render(&app, 100, 28);
    let empty_text = screen(&empty_term, 100);
    assert!(empty_text.contains("尚无 YARA 规则集"));
    assert!(empty_text.contains("按 a 导入"));

    // Populate with checked sets (one ok, one warning, one error, one unchecked).
    app.rules_page.sets = vec![
        crate::yara_library::RuleSet {
            name: "alpha".into(),
            path: dir.path().join("rules/alpha.yar"),
            enabled: true,
            added_at: 1_700_000_000,
            last_check: Some(crate::yara_library::CheckResult {
                rule_count: Some(3),
                file_count: 1,
                sha256: Some("abc123".into()),
                fingerprint: vec![],
                error: None,
                warnings: vec![],
                checked_at: 1_700_000_100,
            }),
        },
        crate::yara_library::RuleSet {
            name: "beta".into(),
            path: dir.path().join("rules/beta.yar"),
            enabled: false,
            added_at: 1_700_000_000,
            last_check: Some(crate::yara_library::CheckResult {
                rule_count: None,
                file_count: 1,
                sha256: None,
                fingerprint: vec![],
                error: Some("syntax error on line 1".into()),
                warnings: vec!["slow pattern warning".into()],
                checked_at: 1_700_000_200,
            }),
        },
    ];
    app.rules_page.row = 1;

    // Narrow 80x24 layout works and displays both list and detail; scrolling detail shows errors and warnings.
    let narrow = render(&app, 80, 24);
    let narrow_text = screen(&narrow, 80);
    assert!(narrow_text.contains("alpha"));
    assert!(narrow_text.contains("beta"));
    assert!(narrow_text.contains("通过"));
    assert!(narrow_text.contains("失败"));
    key(&mut app, KeyCode::Tab);
    key(&mut app, KeyCode::End);
    let scrolled = render(&app, 80, 24);
    let scrolled_text = screen(&scrolled, 80);
    assert!(scrolled_text.contains("syntax error on line 1"));
    assert!(scrolled_text.contains("slow pattern warning"));

    // Tiny terminal (< 60x16) preserves existing size notice.
    let tiny = render(&app, 59, 15);
    assert!(screen(&tiny, 59).contains("终端过小"));
    app.resize(100, 28);
    let _restored = render(&app, 100, 28);

    // Corrupted registry on disk reports error without crashing or clearing displayed sets.
    std::fs::create_dir_all(&app.cache).unwrap();
    std::fs::write(app.cache.join("yara-library.json"), b"{not valid json").unwrap();
    key(&mut app, KeyCode::Char('r'));
    settle_rules(&mut app);
    assert_eq!(app.rules_page.sets.len(), 2);
    assert!(app.rules_page.error.is_some());
    let err_frame = render(&app, 100, 28);
    assert!(screen(&err_frame, 100).contains("最近错误"));
}

#[test]
fn rules_page_import_toggle_remove_and_check_lifecycle() {
    let dir = tempfile::tempdir().unwrap();
    let rules_dir = dir.path().join("rules");
    std::fs::create_dir_all(&rules_dir).unwrap();
    let good = rules_dir.join("good.yar");
    let bad = rules_dir.join("bad.yar");
    std::fs::write(&good, VALID_RULE).unwrap();
    std::fs::write(&bad, BROKEN_RULE).unwrap();

    let mut app = App::new(
        None,
        dir.path().join("symbols"),
        dir.path().join("cache"),
        Settings::default(),
    );
    app.root = dir.path().to_path_buf();
    app.switch_page(Page::Rules);
    settle_rules(&mut app);

    // Open import dialog and reject invalid name.
    key(&mut app, KeyCode::Char('a'));
    assert!(matches!(app.dialog, Some(Dialog::RulesImport { .. })));
    app.paste("bad name!");
    key(&mut app, KeyCode::Tab);
    app.paste("rules/go");
    // Path prefix completion via Ctrl+L completes rules/good.yar.
    ctrl_key(&mut app, KeyCode::Char('l'));
    if let Some(Dialog::RulesImport { fields, .. }) = &app.dialog {
        assert_eq!(fields[1], "rules/good.yar");
    } else {
        panic!("expected RulesImport dialog");
    }
    ctrl_key(&mut app, KeyCode::Enter);
    assert!(matches!(
        &app.dialog,
        Some(Dialog::RulesImport { error, .. }) if error.contains("英文字母")
    ));

    // Fix name and submit valid import.
    if let Some(Dialog::RulesImport { fields, .. }) = &mut app.dialog {
        fields[0] = "good_set".into();
    }
    ctrl_key(&mut app, KeyCode::Enter);
    assert!(app.dialog.is_none());
    settle_rules(&mut app);
    assert_eq!(app.rules_page.sets.len(), 1);
    assert_eq!(app.rules_page.sets[0].name, "good_set");
    assert!(app.rules_page.sets[0].enabled);

    // Import broken rule set as well.
    key(&mut app, KeyCode::Char('a'));
    if let Some(Dialog::RulesImport { fields, .. }) = &mut app.dialog {
        fields[0] = "bad_set".into();
        fields[1] = bad.display().to_string();
    }
    ctrl_key(&mut app, KeyCode::Enter);
    settle_rules(&mut app);
    assert_eq!(app.rules_page.sets.len(), 2);

    // Toggle enable/disable with Space.
    app.rules_page.row = 1; // good_set (sorted alphabetically: bad_set, good_set)
    assert_eq!(app.rules_page.sets[1].name, "good_set");
    key(&mut app, KeyCode::Char(' '));
    settle_rules(&mut app);
    assert!(!app.rules_page.sets[1].enabled);
    key(&mut app, KeyCode::Char(' '));
    settle_rules(&mut app);
    assert!(app.rules_page.sets[1].enabled);

    // Check single (good_set) -> passes.
    key(&mut app, KeyCode::Char('t'));
    settle_rules(&mut app);
    let good_check = app.rules_page.sets[1].last_check.as_ref().unwrap();
    assert!(good_check.error.is_none());
    assert_eq!(good_check.rule_count, Some(1));
    assert_eq!(good_check.file_count, 1);

    // Check all (T) -> bad_set fails with compile error, good_set passes.
    key(&mut app, KeyCode::Char('T'));
    settle_rules(&mut app);
    let bad_check = app.rules_page.sets[0].last_check.as_ref().unwrap();
    assert!(bad_check.error.is_some());
    app.rules_page.row = 0;
    let frame = render(&app, 110, 30);
    assert!(screen(&frame, 110).contains("编译错误"));

    // Remove requires two-step confirmation; Esc cancels; second Delete removes without deleting source file.
    key(&mut app, KeyCode::Delete);
    assert!(app.rules_page.confirm_remove.is_some());
    assert!(app.status.contains("不删除源文件"));
    key(&mut app, KeyCode::Esc);
    assert!(app.rules_page.confirm_remove.is_none());
    assert_eq!(app.rules_page.sets.len(), 2);

    key(&mut app, KeyCode::Delete);
    key(&mut app, KeyCode::Delete);
    settle_rules(&mut app);
    assert_eq!(app.rules_page.sets.len(), 1);
    assert_eq!(app.rules_page.sets[0].name, "good_set");
    assert!(
        bad.exists(),
        "removing rule set must not delete source file"
    );
}

#[test]
fn rules_page_cancel_check_preserves_existing_sets() {
    let dir = tempfile::tempdir().unwrap();
    let rule = dir.path().join("ok.yar");
    std::fs::write(&rule, VALID_RULE).unwrap();
    crate::engine_service::yara_library_add(&dir.path().join("cache"), "ok", &rule).unwrap();

    let mut app = App::new(
        None,
        dir.path().join("symbols"),
        dir.path().join("cache"),
        Settings::default(),
    );
    app.switch_page(Page::Rules);
    settle_rules(&mut app);
    assert_eq!(app.rules_page.sets.len(), 1);

    // Simulate a running check job and cancel with Esc.
    let job = Job::default();
    let cancel_flag = job.cancel.clone();
    let (tx, rx) = mpsc::channel();
    app.task_id += 1;
    app.job = Some(job);
    app.receiver = Some(rx);
    key(&mut app, KeyCode::Esc);
    assert!(cancel_flag.load(Ordering::Relaxed));
    let _ = tx.send(WorkerEvent::Tagged(
        app.task_id,
        app.object_version,
        Box::new(WorkerEvent::Failed("任务已取消".into())),
    ));
    app.drain();
    assert!(app.job.is_none());
    assert_eq!(app.rules_page.sets.len(), 1);
    assert!(app.status.contains("已取消"));
}

#[test]
fn rules_check_while_analysis_running_does_not_cancel_analysis() {
    let dir = tempfile::tempdir().unwrap();
    let rule = dir.path().join("ok.yar");
    std::fs::write(&rule, VALID_RULE).unwrap();
    let cache = dir.path().join("cache");
    crate::engine_service::yara_library_add(&cache, "ok", &rule).unwrap();

    let mut app = App::new(None, dir.path().join("symbols"), cache, Settings::default());
    app.switch_page(Page::Rules);
    settle_rules(&mut app);
    assert_eq!(app.rules_page.sets.len(), 1);

    // Simulate an in-flight analysis job.
    let analysis_job = Job::default();
    let cancel_flag = analysis_job.cancel.clone();
    let (_tx, rx) = mpsc::channel::<WorkerEvent>();
    app.task_id += 1;
    let original_task_id = app.task_id;
    app.job = Some(analysis_job);
    app.receiver = Some(rx);

    // Pressing t or T must NOT cancel the running analysis.
    key(&mut app, KeyCode::Char('t'));
    assert!(!cancel_flag.load(Ordering::Relaxed));
    assert_eq!(app.task_id, original_task_id);
    assert!(app.status.contains("任务执行中"));

    key(&mut app, KeyCode::Char('T'));
    assert!(!cancel_flag.load(Ordering::Relaxed));
    assert_eq!(app.task_id, original_task_id);

    // Independent list refresh (r) still works without cancelling analysis.
    key(&mut app, KeyCode::Char('r'));
    assert!(!cancel_flag.load(Ordering::Relaxed));
    assert_eq!(app.task_id, original_task_id);
    let deadline = Instant::now() + Duration::from_secs(5);
    while app.rules_page.has_background_work() {
        app.drain();
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(5));
    }
    assert!(!cancel_flag.load(Ordering::Relaxed));
}

#[test]
fn rules_page_mouse_hits_list_detail_scroll_and_footer_buttons() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = App::new(
        None,
        dir.path().join("symbols"),
        dir.path().join("cache"),
        Settings::default(),
    );
    app.rules_page.sets = vec![
        crate::yara_library::RuleSet {
            name: "first".into(),
            path: dir.path().join("first.yar"),
            enabled: true,
            added_at: 1_700_000_000,
            last_check: None,
        },
        crate::yara_library::RuleSet {
            name: "second".into(),
            path: dir.path().join("second.yar"),
            enabled: true,
            added_at: 1_700_000_000,
            last_check: Some(crate::yara_library::CheckResult {
                rule_count: None,
                file_count: 1,
                sha256: None,
                fingerprint: vec![],
                error: Some(
                    (0..40)
                        .map(|i| format!("err line {i}"))
                        .collect::<Vec<_>>()
                        .join("\n"),
                ),
                warnings: vec![],
                checked_at: 1_700_000_100,
            }),
        },
    ];
    app.rules_page.loaded = true;

    // Click tab "4 规则" from Analysis page.
    app.page = Page::Analysis;
    let _frame = render(&app, 120, 30);
    let rules_tab = app
        .hits
        .borrow()
        .tabs
        .iter()
        .find(|(_, p)| *p == Page::Rules)
        .unwrap()
        .0;
    click(&mut app, rules_tab.x + 1, rules_tab.y);
    assert_eq!(app.page, Page::Rules);
    settle_rules(&mut app);

    // Re-populate in-memory sets for deterministic hit testing.
    app.rules_page.sets = vec![
        crate::yara_library::RuleSet {
            name: "first".into(),
            path: dir.path().join("first.yar"),
            enabled: true,
            added_at: 1_700_000_000,
            last_check: None,
        },
        crate::yara_library::RuleSet {
            name: "second".into(),
            path: dir.path().join("second.yar"),
            enabled: true,
            added_at: 1_700_000_000,
            last_check: Some(crate::yara_library::CheckResult {
                rule_count: None,
                file_count: 1,
                sha256: None,
                fingerprint: vec![],
                error: Some(
                    (0..40)
                        .map(|i| format!("err line {i}"))
                        .collect::<Vec<_>>()
                        .join("\n"),
                ),
                warnings: vec![],
                checked_at: 1_700_000_100,
            }),
        },
    ];
    let _frame = render(&app, 120, 24);
    let hits = app.hits.borrow().clone();

    // Click second row in rules list.
    click(&mut app, hits.rules_list.x + 2, hits.rules_list.y + 2);
    assert_eq!(app.rules_page.row, 1);
    assert!(!app.rules_page.detail_focus);

    // Render again and scroll wheel on detail pane.
    let _frame = render(&app, 120, 24);
    let detail = app.hits.borrow().rules_detail;
    app.mouse(MouseEvent {
        kind: MouseEventKind::ScrollDown,
        column: detail.x + 2,
        row: detail.y + 2,
        modifiers: KeyModifiers::NONE,
    });
    assert!(app.rules_page.detail_focus);
    assert!(app.rules_page.detail_scroll > 0);

    // Click footer "导入规则 a" button.
    let import_btn = app
        .hits
        .borrow()
        .buttons
        .iter()
        .find(|(_, k)| *k == KeyCode::Char('a'))
        .unwrap()
        .0;
    click(&mut app, import_btn.x + 1, import_btn.y);
    assert!(matches!(app.dialog, Some(Dialog::RulesImport { .. })));
}

#[test]
fn yara_parameter_form_four_way_exclusivity_multi_select_and_jump() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("cache");
    let r1 = dir.path().join("one.yar");
    let r2 = dir.path().join("two.yar");
    std::fs::write(&r1, VALID_RULE).unwrap();
    std::fs::write(&r2, ALT_RULE).unwrap();

    let mut app = App::new(
        None,
        dir.path().join("symbols"),
        cache.clone(),
        Settings::default(),
    );
    app.page = Page::Analysis;

    // Non-YARA plugin does NOT show YARA library fields.
    app.select_plugin(Plugin::Pslist);
    assert!(!app.parameter_fields(false).contains(&YARA_LIB_MODE_FIELD));

    // Empty library: YARA plugin parameter form shows jump-to-rules-page button and jumps on Ctrl+G.
    app.select_plugin(Plugin::LinuxYarascan);
    app.windows_parameters();
    settle_rules(&mut app);
    let empty_form = render(&app, 120, 32);
    let form_text = screen(&empty_form, 120);
    assert!(form_text.contains("YARA 规则库"));
    assert!(form_text.contains("前往规则页"));
    ctrl_key(&mut app, KeyCode::Char('g'));
    assert_eq!(app.page, Page::Rules);
    assert!(app.dialog.is_none());
    settle_rules(&mut app);

    // Register two rule sets.
    crate::engine_service::yara_library_add(&cache, "one", &r1).unwrap();
    crate::engine_service::yara_library_add(&cache, "two", &r2).unwrap();
    app.refresh_rules_page();
    settle_rules(&mut app);

    // Running YARA plugin with no input still opens parameter form.
    app.switch_page(Page::Analysis);
    app.select_plugin(Plugin::LinuxYarascan);
    app.request_analysis(false);
    assert!(matches!(app.dialog, Some(Dialog::WindowsParameters { .. })));
    settle_rules(&mut app);

    // Conflict: pattern + AllEnabled rejected with backend error message.
    if let Some(Dialog::WindowsParameters {
        fields,
        yara_library,
        ..
    }) = &mut app.dialog
    {
        fields[7] = "hello".into();
        yara_library.mode = YaraLibraryMode::AllEnabled;
    }
    ctrl_key(&mut app, KeyCode::Enter);
    assert!(matches!(
        &app.dialog,
        Some(Dialog::WindowsParameters { error, .. })
            if error.contains("必须且只能指定一种输入")
    ));

    // Named mode with no sets selected rejected with backend error message.
    if let Some(Dialog::WindowsParameters {
        fields,
        yara_library,
        ..
    }) = &mut app.dialog
    {
        fields[7].clear();
        yara_library.mode = YaraLibraryMode::Named;
        yara_library.selected_sets.clear();
    }
    ctrl_key(&mut app, KeyCode::Enter);
    assert!(matches!(
        &app.dialog,
        Some(Dialog::WindowsParameters { error, .. })
            if error.contains("至少一个 YARA 规则集名称")
    ));

    // Multi-select both sets via Space / toggle and save.
    if let Some(Dialog::WindowsParameters {
        field,
        yara_library,
        ..
    }) = &mut app.dialog
    {
        *field = YARA_LIB_SET_FIELD_BASE;
        yara_library.selected_sets.clear();
    }
    key(&mut app, KeyCode::Char(' ')); // selects "one"
    if let Some(Dialog::WindowsParameters { field, .. }) = &mut app.dialog {
        *field = YARA_LIB_SET_FIELD_BASE + 1;
    }
    key(&mut app, KeyCode::Char(' ')); // selects "two"
    ctrl_key(&mut app, KeyCode::Enter);
    assert!(app.dialog.is_none());
    assert_eq!(
        app.analysis_options.yara_library,
        Some(crate::yara_library::YaraLibrarySelection::Named(vec![
            "one".into(),
            "two".into()
        ]))
    );

    // Request key, view key, and parameter drafts include yara_library.
    let key_named = app.request_key();
    app.select_plugin(Plugin::Pslist);
    assert_eq!(app.analysis_options.yara_library, None);
    app.select_plugin(Plugin::LinuxYarascan);
    assert_eq!(
        app.analysis_options.yara_library,
        Some(crate::yara_library::YaraLibrarySelection::Named(vec![
            "one".into(),
            "two".into()
        ]))
    );
    app.analysis_options.yara_library = Some(crate::yara_library::YaraLibrarySelection::AllEnabled);
    assert_ne!(app.request_key(), key_named);
}

#[test]
fn yara_library_changes_invalidate_in_memory_results_and_show_diagnostics() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("cache");
    let image = dir.path().join("mem.raw");
    let rule = dir.path().join("scan.yar");
    std::fs::write(
        &image,
        b"prefix TUI_YARA_SENTINEL middle TUI_YARA_SECOND suffix",
    )
    .unwrap();
    std::fs::write(&rule, VALID_RULE).unwrap();
    crate::engine_service::yara_library_add(&cache, "scan", &rule).unwrap();

    let mut app = App::new(
        Some(image),
        dir.path().join("symbols"),
        cache.clone(),
        Settings {
            remote_symbols: false,
            ..Settings::default()
        },
    );
    app.page = Page::Analysis;
    app.select_plugin(Plugin::LinuxYarascan);
    app.analysis_options.yara_library = Some(crate::yara_library::YaraLibrarySelection::AllEnabled);

    // Run LinuxYarascan using rule library (valid input without pattern/file/rules).
    app.activate_plugin(Plugin::LinuxYarascan);
    settle_rules(&mut app);
    let first = app.result().expect("yarascan result").clone();
    assert_eq!(first.rows.len(), 1);
    assert!(first.rows[0].iter().any(|c| c.contains("hit_sentinel")));

    // Modify source .yar file on disk; switching back to Analysis marks result as stale.
    std::fs::write(&rule, ALT_RULE).unwrap();
    app.switch_page(Page::Rules);
    settle_rules(&mut app);
    app.switch_page(Page::Analysis);
    assert_eq!(app.current_origin(), Some("旧规则结果 · Ctrl+R 重新分析"));

    // Activating the plugin must NOT reuse the stale in-memory result; it re-runs and gets new hits + source-change diagnostic.
    app.activate_plugin(Plugin::LinuxYarascan);
    settle_rules(&mut app);
    let second = app.result().expect("re-analyzed yarascan result").clone();
    assert_eq!(second.rows.len(), 1);
    assert!(second.rows[0].iter().any(|c| c.contains("hit_second")));
    assert!(
        second
            .diagnostics
            .iter()
            .any(|d| d.contains("源文件已变化"))
    );

    // Diagnostics popup (v) displays source-change diagnostic and baseline hints.
    let mut with_baseline = second.clone();
    with_baseline
        .diagnostics
        .push("无法保存 YARA 规则库来源基线：锁冲突".into());
    let text = status::diagnostics_text(&with_baseline);
    assert!(text.contains("YARA 规则库"));
    assert!(text.contains("源文件已变化"));
    assert!(text.contains("无法保存 YARA 规则库来源基线"));
}

#[test]
fn rules_page_ignores_stale_query_mutation_and_check_events() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = App::new(
        None,
        dir.path().join("symbols"),
        dir.path().join("cache"),
        Settings::default(),
    );
    app.page = Page::Rules;
    app.rules_page.sets = vec![crate::yara_library::RuleSet {
        name: "current".into(),
        path: dir.path().join("current.yar"),
        enabled: true,
        added_at: 1,
        last_check: None,
    }];

    // Stale WorkerEvent::Tagged with wrong task_id is ignored.
    let (tx, rx) = mpsc::channel();
    app.task_id = 10;
    app.object_version = 2;
    app.receiver = Some(rx);
    let _ = tx.send(WorkerEvent::Tagged(
        9,
        2,
        Box::new(WorkerEvent::YaraRulesChecked {
            checked: vec![],
            sets: Ok(vec![]),
        }),
    ));
    // Stale WorkerEvent::Tagged with wrong object_version is ignored.
    let _ = tx.send(WorkerEvent::Tagged(
        10,
        1,
        Box::new(WorkerEvent::YaraRulesChecked {
            checked: vec![],
            sets: Ok(vec![]),
        }),
    ));
    app.drain();
    assert_eq!(app.rules_page.sets.len(), 1);
    assert_eq!(app.rules_page.sets[0].name, "current");

    // Stale background list refresh with bumped version is ignored.
    app.refresh_rules_page();
    app.rules_page.version = app.rules_page.version.wrapping_add(1);
    settle_rules(&mut app);
    assert_eq!(app.rules_page.sets.len(), 1);
    assert_eq!(app.rules_page.sets[0].name, "current");
}
