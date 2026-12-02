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

    // Modify source .yar file on disk; switching back to Analysis triggers async manifest check and marks result as stale.
    std::fs::write(&rule, ALT_RULE).unwrap();
    app.switch_page(Page::Rules);
    settle_rules(&mut app);
    app.switch_page(Page::Analysis);
    settle_rules(&mut app);
    assert_eq!(app.current_origin(), Some("旧规则结果 · Ctrl+R 重新分析"));

    // Activating the plugin with an in-memory result displays it immediately as Checking,
    // does NOT auto-start analysis, and marks it Stale once the background check finishes.
    app.activate_plugin(Plugin::LinuxYarascan);
    assert!(
        app.job.is_none(),
        "activation with cached result must not auto-start analysis"
    );
    assert_eq!(app.current_origin(), Some("正在确认规则"));
    settle_rules(&mut app);
    assert!(app.job.is_none());
    assert_eq!(app.current_origin(), Some("旧规则结果 · Ctrl+R 重新分析"));

    // User explicitly triggers Ctrl+R -> re-analyzes and gets new hits + source-change diagnostic.
    ctrl_key(&mut app, KeyCode::Char('r'));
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
            rules_version: app.rules_page.version,
            checked: vec![],
            sets: Ok(vec![]),
        }),
    ));
    // Stale WorkerEvent::Tagged with wrong object_version is ignored.
    let _ = tx.send(WorkerEvent::Tagged(
        10,
        1,
        Box::new(WorkerEvent::YaraRulesChecked {
            rules_version: app.rules_page.version,
            checked: vec![],
            sets: Ok(vec![]),
        }),
    ));
    app.drain();
    assert_eq!(app.rules_page.sets.len(), 1);
    assert_eq!(app.rules_page.sets[0].name, "current");
}

#[test]
fn s1_detects_unchecked_inc_edit_during_scan_edit_and_dir_add_delete() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("cache");
    let image = dir.path().join("mem.raw");
    std::fs::write(
        &image,
        b"prefix TUI_YARA_SENTINEL middle TUI_YARA_SECOND tail TUI_YARA_THIRD end",
    )
    .unwrap();

    // 1a) Unchecked rule set with .inc include file modified on disk.
    let rules_dir = dir.path().join("inc_rules");
    std::fs::create_dir_all(&rules_dir).unwrap();
    let inc_file = rules_dir.join("defs.inc");
    let main_file = rules_dir.join("main.yar");
    std::fs::write(&inc_file, VALID_RULE).unwrap();
    std::fs::write(&main_file, "include \"defs.inc\"\n").unwrap();
    // Registered WITHOUT calling yara_library_check -> last_check is None!
    crate::engine_service::yara_library_add(&cache, "inc_set", &rules_dir).unwrap();

    let mut app = App::new(
        Some(image.clone()),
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

    app.activate_plugin(Plugin::LinuxYarascan);
    settle_rules(&mut app);
    let r1 = app.result().expect("initial inc scan").clone();
    assert_eq!(r1.rows.len(), 1);
    assert!(r1.rows[0].iter().any(|c| c.contains("hit_sentinel")));
    assert_ne!(app.current_origin(), Some("旧规则结果 · Ctrl+R 重新分析"));

    // Edit ONLY the included .inc file (never checked).
    std::fs::write(&inc_file, ALT_RULE).unwrap();
    app.switch_page(Page::Rules);
    settle_rules(&mut app);
    app.switch_page(Page::Analysis);
    settle_rules(&mut app);
    assert_eq!(app.current_origin(), Some("旧规则结果 · Ctrl+R 重新分析"));

    // Explicit Ctrl+R re-runs and picks up hit_second.
    ctrl_key(&mut app, KeyCode::Char('r'));
    settle_rules(&mut app);
    let r2 = app.result().expect("updated inc scan").clone();
    assert_eq!(r2.rows.len(), 1);
    assert!(r2.rows[0].iter().any(|c| c.contains("hit_second")));

    // 1b) File modified DURING analysis (after compile captured manifest, before Done arrives).
    let selection = crate::yara_library::YaraLibrarySelection::AllEnabled;
    let compiled_manifest =
        crate::engine_service::yara_library_manifest(&cache, &selection, &Job::default()).unwrap();
    // Simulate edit happening while the scan was running:
    std::fs::write(&inc_file, VALID_RULE).unwrap();
    let req_key = app.request_key();
    let (tx, rx) = mpsc::channel();
    app.task_id += 1;
    app.job = Some(Job::default());
    app.receiver = Some(rx);
    app.active_request = Some(Execution {
        plugin: Plugin::LinuxYarascan,
        key: req_key.clone(),
        parameters: app.parameter_summary(),
        snapshot: ExecutionSnapshot {
            force: false,
            plugin: Plugin::LinuxYarascan,
            options: app.analysis_options.clone(),
            dump: None,
        },
    });
    tx.send(WorkerEvent::Tagged(
        app.task_id,
        app.object_version,
        Box::new(WorkerEvent::DoneWithYaraManifest(
            Outcome::Ready(r2.clone()),
            Some(compiled_manifest),
        )),
    ))
    .unwrap();
    app.drain();
    settle_rules(&mut app);
    assert_eq!(
        app.current_origin(),
        Some("旧规则结果 · Ctrl+R 重新分析"),
        "edit during scan must mark result stale"
    );

    // 1c) Directory file add and delete.
    ctrl_key(&mut app, KeyCode::Char('r'));
    settle_rules(&mut app);
    assert_ne!(app.current_origin(), Some("旧规则结果 · Ctrl+R 重新分析"));
    let extra = rules_dir.join("extra.yar");
    std::fs::write(
        &extra,
        r#"rule hit_third { strings: $c = "TUI_YARA_THIRD" condition: $c }"#,
    )
    .unwrap();
    // Activating without visiting Rules page shows Checking, then marks Stale (never auto-runs).
    app.activate_plugin(Plugin::LinuxYarascan);
    assert!(app.job.is_none());
    assert_eq!(app.current_origin(), Some("正在确认规则"));
    settle_rules(&mut app);
    assert!(app.job.is_none());
    assert_eq!(app.current_origin(), Some("旧规则结果 · Ctrl+R 重新分析"));
    // Explicit Ctrl+R picks up added file.
    ctrl_key(&mut app, KeyCode::Char('r'));
    settle_rules(&mut app);
    let r_added = app.result().expect("dir add scan").clone();
    assert_eq!(r_added.rows.len(), 2);
    assert!(
        r_added
            .rows
            .iter()
            .any(|row| row.iter().any(|c| c.contains("hit_third")))
    );
    // Delete extra.yar -> returning to Analysis detects removal and marks Stale; Ctrl+R updates rows.
    std::fs::remove_file(&extra).unwrap();
    app.switch_page(Page::Rules);
    settle_rules(&mut app);
    app.switch_page(Page::Analysis);
    settle_rules(&mut app);
    assert_eq!(app.current_origin(), Some("旧规则结果 · Ctrl+R 重新分析"));
    ctrl_key(&mut app, KeyCode::Char('r'));
    settle_rules(&mut app);
    let r_removed = app.result().expect("dir delete scan").clone();
    assert_eq!(r_removed.rows.len(), 1);

    // 1d) Check failure (corrupted registry) is treated as Unconfirmed, not Fresh.
    std::fs::write(cache.join("yara-library.json"), b"{corrupt").unwrap();
    app.switch_page(Page::Rules);
    settle_rules(&mut app);
    app.switch_page(Page::Analysis);
    settle_rules(&mut app);
    assert_eq!(
        app.current_origin(),
        Some("无法确认规则是否变化 · Ctrl+R 重新分析")
    );
}

#[test]
fn s2_zero_false_positives_for_unrelated_sets_check_baseline_and_draft_change() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("cache");
    let image = dir.path().join("mem.raw");
    let alpha = dir.path().join("alpha.yar");
    let beta = dir.path().join("beta.yar");
    std::fs::write(
        &image,
        b"prefix TUI_YARA_SENTINEL middle TUI_YARA_SECOND suffix",
    )
    .unwrap();
    std::fs::write(&alpha, VALID_RULE).unwrap();
    std::fs::write(&beta, ALT_RULE).unwrap();
    crate::engine_service::yara_library_add(&cache, "alpha", &alpha).unwrap();
    crate::engine_service::yara_library_add(&cache, "beta", &beta).unwrap();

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
    app.analysis_options.yara_library =
        Some(crate::yara_library::YaraLibrarySelection::Named(vec![
            "alpha".into(),
        ]));

    // First run writes `observed` baseline to yara-library.json; result MUST stay Fresh!
    app.activate_plugin(Plugin::LinuxYarascan);
    settle_rules(&mut app);
    let alpha_key = app.displayed_request_key();
    assert_eq!(
        app.yara_freshness.get(&alpha_key),
        Some(&YaraFreshness::Fresh)
    );
    assert_ne!(app.current_origin(), Some("旧规则结果 · Ctrl+R 重新分析"));

    // Toggle UNRELATED set `beta` on Rules page -> `alpha` result MUST stay Fresh!
    app.switch_page(Page::Rules);
    settle_rules(&mut app);
    app.rules_page.row = 1; // beta
    assert_eq!(app.rules_page.sets[1].name, "beta");
    key(&mut app, KeyCode::Char(' '));
    settle_rules(&mut app);
    app.switch_page(Page::Analysis);
    settle_rules(&mut app);
    assert_eq!(
        app.yara_freshness.get(&alpha_key),
        Some(&YaraFreshness::Fresh)
    );
    assert_ne!(app.current_origin(), Some("旧规则结果 · Ctrl+R 重新分析"));

    // Check unchanged `alpha` (writes `last_check` to yara-library.json) -> MUST stay Fresh!
    app.switch_page(Page::Rules);
    settle_rules(&mut app);
    app.rules_page.row = 0; // alpha
    key(&mut app, KeyCode::Char('t'));
    settle_rules(&mut app);
    app.switch_page(Page::Analysis);
    settle_rules(&mut app);
    assert_eq!(
        app.yara_freshness.get(&alpha_key),
        Some(&YaraFreshness::Fresh)
    );
    assert_ne!(app.current_origin(), Some("旧规则结果 · Ctrl+R 重新分析"));

    // Ctrl+R re-run -> MUST stay Fresh!
    ctrl_key(&mut app, KeyCode::Char('r'));
    settle_rules(&mut app);
    assert_eq!(
        app.yara_freshness.get(&alpha_key),
        Some(&YaraFreshness::Fresh)
    );

    // Engine cache hit (after clearing TUI in-memory results) still receives the compiled manifest and stays Fresh.
    app.results.clear();
    app.clear_yara_result_state();
    app.activate_plugin(Plugin::LinuxYarascan);
    settle_rules(&mut app);
    assert!(
        app.result_origins
            .get(&alpha_key)
            .is_some_and(|origin| origin.starts_with("读取缓存")),
        "expected engine cache hit: {:?}",
        app.result_origins.get(&alpha_key)
    );
    assert!(
        app.yara_result_snapshots.contains_key(&alpha_key),
        "engine cache hit must still populate compiled source manifest"
    );
    assert_eq!(
        app.yara_freshness.get(&alpha_key),
        Some(&YaraFreshness::Fresh)
    );

    // Changing the current draft without re-running does NOT compare the displayed `alpha` result against the new draft.
    app.analysis_options.yara_library =
        Some(crate::yara_library::YaraLibrarySelection::Named(vec![
            "beta".into(),
        ]));
    app.schedule_current_yara_freshness_check();
    settle_rules(&mut app);
    assert_eq!(
        app.yara_freshness.get(&alpha_key),
        Some(&YaraFreshness::Fresh)
    );
}

#[test]
fn s4_rules_import_dialog_scrolls_and_separates_submit_and_browse_hits() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = App::new(
        None,
        dir.path().join("symbols"),
        dir.path().join("cache"),
        Settings::default(),
    );
    app.root = dir.path().to_path_buf();
    app.switch_page(Page::Rules);
    settle_rules(&mut app);

    // 100x28: submit and browse buttons have distinct non-overlapping hitboxes.
    key(&mut app, KeyCode::Char('a'));
    let _frame = render(&app, 100, 28);
    let hits = app.hits.borrow().clone();
    let submit_rect = hits
        .buttons
        .iter()
        .find(|(_, k)| *k == KeyCode::Enter)
        .expect("submit button visible at 100x28")
        .0;
    let browse_rect = hits.rules_browse_button;
    assert!(browse_rect.width > 0 && browse_rect.height == 1);
    assert!(
        submit_rect.right() <= browse_rect.x || browse_rect.y != submit_rect.y,
        "submit and browse hitboxes must not overlap"
    );

    // Clicking browse opens Dialog::Files instead of submitting.
    click(&mut app, browse_rect.x + 1, browse_rect.y);
    assert!(matches!(
        app.dialog,
        Some(Dialog::Files {
            kind: InputKind::YaraRulePath,
            ..
        })
    ));
    key(&mut app, KeyCode::Esc);
    assert!(matches!(app.dialog, Some(Dialog::RulesImport { .. })));

    // Clicking submit triggers import validation instead of browsing.
    let _frame = render(&app, 100, 28);
    click(&mut app, submit_rect.x + 1, submit_rect.y);
    assert!(matches!(
        &app.dialog,
        Some(Dialog::RulesImport { error, .. }) if error.contains("英文字母")
    ));

    // 60x16: scrolling brings submit and browse buttons into view with valid hitboxes.
    if let Some(Dialog::RulesImport { field, error, .. }) = &mut app.dialog {
        *field = 2;
        error.clear();
    }
    let _small_submit = render(&app, 60, 16);
    let small_hits = app.hits.borrow().clone();
    let small_popup = small_hits.popup;
    let small_submit_btn = small_hits
        .buttons
        .iter()
        .find(|(_, k)| *k == KeyCode::Enter)
        .expect("submit button visible when focused at 60x16")
        .0;
    assert!(small_popup.contains(Position::new(small_submit_btn.x, small_submit_btn.y)));

    key(&mut app, KeyCode::Tab); // moves to field 3 (browse)
    let _small_browse = render(&app, 60, 16);
    let browse_hits = app.hits.borrow().clone();
    assert!(browse_hits.rules_browse_button.width > 0);
    assert!(browse_hits.popup.contains(Position::new(
        browse_hits.rules_browse_button.x,
        browse_hits.rules_browse_button.y
    )));
    click(
        &mut app,
        browse_hits.rules_browse_button.x + 1,
        browse_hits.rules_browse_button.y,
    );
    assert!(matches!(
        app.dialog,
        Some(Dialog::Files {
            kind: InputKind::YaraRulePath,
            ..
        })
    ));
}

#[test]
fn g1_d1_parameter_form_shows_missing_disabled_sets_and_load_error() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("cache");
    let r1 = dir.path().join("one.yar");
    let r2 = dir.path().join("two.yar");
    std::fs::write(&r1, VALID_RULE).unwrap();
    std::fs::write(&r2, ALT_RULE).unwrap();
    crate::engine_service::yara_library_add(&cache, "one", &r1).unwrap();
    crate::engine_service::yara_library_add(&cache, "two", &r2).unwrap();

    let mut app = App::new(
        None,
        dir.path().join("symbols"),
        cache.clone(),
        Settings::default(),
    );
    app.page = Page::Analysis;
    app.select_plugin(Plugin::LinuxYarascan);
    app.analysis_options.yara_library =
        Some(crate::yara_library::YaraLibrarySelection::Named(vec![
            "one".into(),
            "two".into(),
        ]));

    // Externally remove `two` and disable `one`.
    crate::engine_service::yara_library_remove(&cache, "two").unwrap();
    crate::engine_service::yara_library_set_enabled(&cache, "one", false).unwrap();

    app.windows_parameters();
    settle_rules(&mut app);

    // Both disabled `one` and missing `two` are explicitly rendered and selectable to uncheck.
    let frame = render(&app, 120, 32);
    let text = screen(&frame, 120);
    assert!(text.contains("one (已停用)"));
    assert!(text.contains("two (已缺失"));

    // Saving while missing/disabled sets are selected fails with Chinese guidance.
    ctrl_key(&mut app, KeyCode::Enter);
    assert!(matches!(
        &app.dialog,
        Some(Dialog::WindowsParameters { error, .. })
            if error.contains("已停用") || error.contains("已缺失")
    ));

    // Unchecking the missing `two` removes it cleanly from `selected_sets`.
    if let Some(Dialog::WindowsParameters { field, .. }) = &mut app.dialog {
        *field = YARA_LIB_SET_FIELD_BASE + 1; // index 0 = available `one`, index 1 = missing `two`
    }
    key(&mut app, KeyCode::Char(' '));
    if let Some(Dialog::WindowsParameters { yara_library, .. }) = &app.dialog {
        assert_eq!(yara_library.selected_sets, vec!["one".to_string()]);
    } else {
        panic!("expected WindowsParameters dialog");
    }

    // D1: Corrupted registry propagates `load_error` and displays it in the parameter form.
    std::fs::write(cache.join("yara-library.json"), b"{bad json").unwrap();
    app.refresh_rules_page();
    settle_rules(&mut app);
    let err_frame = render(&app, 120, 32);
    assert!(screen(&err_frame, 120).contains("读取规则库失败"));
}

#[test]
fn g2_real_production_version_drops_stale_list_and_check_events() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("cache");
    let rule = dir.path().join("a.yar");
    std::fs::write(&rule, VALID_RULE).unwrap();
    crate::engine_service::yara_library_add(&cache, "set_a", &rule).unwrap();

    let mut app = App::new(None, dir.path().join("symbols"), cache, Settings::default());
    app.switch_page(Page::Rules);
    settle_rules(&mut app);
    assert!(app.rules_page.sets[0].enabled);

    // Start a real list refresh (captures old version V), then toggle via Space.
    // Version only increments once the mutation actually completes, and stale queries do not revert it.
    app.refresh_rules_page();
    let version_before = app.rules_page.version;
    key(&mut app, KeyCode::Char(' '));
    settle_rules(&mut app);
    assert!(app.rules_page.version > version_before);
    assert!(
        !app.rules_page.sets[0].enabled,
        "stale pre-mutation list refresh must not revert the toggle"
    );

    // Stale check event with pre-mutation rules_version triggers a refresh and notifies the user.
    let stale_version = app.rules_page.version.wrapping_sub(1);
    app.apply_yara_rules_checked(stale_version, vec![], Ok(vec![]));
    assert!(app.status.contains("已变更"));
    settle_rules(&mut app);
    assert_eq!(app.rules_page.sets.len(), 1);
    assert!(!app.rules_page.sets[0].enabled);
}

#[test]
fn g4_os_switch_source_invalidation_and_tab_close_clean_yara_state() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = App::new(
        None,
        dir.path().join("symbols"),
        dir.path().join("cache"),
        Settings::default(),
    );
    app.page = Page::Analysis;
    let dummy_manifest = crate::yara_library::SourceManifest {
        sets: vec![("s".into(), dir.path().join("s.yar"))],
        files: vec![(dir.path().join("s.yar"), "deadbeef".into())],
    };
    let snap = YaraResultSnapshot {
        selection: crate::yara_library::YaraLibrarySelection::AllEnabled,
        manifest: dummy_manifest,
    };
    let k1 = format!("{}:opts1", Plugin::LinuxYarascan.name());
    let k2 = format!("{}:opts2", Plugin::Vmayarascan.name());
    app.open_tabs = vec![
        OpenTab::Plugin(Plugin::LinuxYarascan),
        OpenTab::Plugin(Plugin::Vmayarascan),
    ];
    app.active_tab = Some(0);
    app.yara_result_snapshots.insert(k1.clone(), snap.clone());
    app.yara_result_snapshots.insert(k2.clone(), snap.clone());
    app.yara_freshness.insert(k1.clone(), YaraFreshness::Stale);
    app.yara_freshness.insert(k2.clone(), YaraFreshness::Fresh);

    // Closing LinuxYarascan tab removes only its YARA snapshot/freshness, leaving Vmayarascan untouched.
    let idx = app
        .open_tabs
        .iter()
        .position(|t| matches!(t, OpenTab::Plugin(Plugin::LinuxYarascan)))
        .unwrap();
    app.close_result_tab(idx);
    assert!(!app.yara_result_snapshots.contains_key(&k1));
    assert!(!app.yara_freshness.contains_key(&k1));
    assert!(app.yara_result_snapshots.contains_key(&k2));
    assert!(app.yara_freshness.contains_key(&k2));

    // select_os clears all remaining YARA snapshot/freshness state.
    app.select_os(crate::analysis::Os::Windows);
    assert!(app.yara_result_snapshots.is_empty());
    assert!(app.yara_freshness.is_empty());

    // invalidate_source clears all YARA snapshot/freshness state.
    app.yara_result_snapshots.insert(k2.clone(), snap);
    app.yara_freshness.insert(k2.clone(), YaraFreshness::Stale);
    app.invalidate_source();
    assert!(app.yara_result_snapshots.is_empty());
    assert!(app.yara_freshness.is_empty());

    // D2: Help popup includes Rules page and shortcuts.
    key(&mut app, KeyCode::Char('H'));
    assert!(matches!(
        &app.dialog,
        Some(Dialog::Detail { text, .. }) if text.contains("4 规则") && text.contains("规则库")
    ));
}

#[test]
fn n1_freshness_completion_is_marker_only_across_esc_pages_tabs_and_jobs() {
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

    // Initial scan without in-memory result starts analysis directly.
    app.activate_plugin(Plugin::LinuxYarascan);
    assert!(app.job.is_some());
    settle_rules(&mut app);
    let yara_key = app.displayed_request_key();
    let first_result = app.result().expect("initial result").clone();
    assert_eq!(
        app.yara_freshness.get(&yara_key),
        Some(&YaraFreshness::Fresh)
    );

    // Export while Checking attaches explicit note to status without changing exported file format.
    app.yara_freshness
        .insert(yara_key.clone(), YaraFreshness::Checking);
    let export_path = dir.path().join("exports/yara-checking.json");
    app.export_result(export_path.clone());
    settle_rules(&mut app);
    assert!(app.status.contains("注意：导出时规则仍在确认中"));
    assert_eq!(
        store::exported(&export_path).unwrap().rows,
        first_result.rows
    );

    // Helper: run a freshness check against current disk state (Fresh, Stale, or Err)
    // and assert task, tab, page, focus, and footer status are untouched.
    let assert_marker_only =
        |app: &mut App, expected_freshness_kind: &str, setup: &dyn Fn(&mut App)| {
            setup(app);
            let page_before = app.page;
            let focus_before = app.focus;
            let tab_before = app.active_tab;
            let job_before = app.job.is_some();
            let task_before = app.task_id;
            let status_before = app.status.clone();

            // Trigger check directly (targeting the displayed result when live, or via switch/force).
            app.schedule_yara_freshness_check_force();
            let deadline = Instant::now() + Duration::from_secs(5);
            while app.rules_page.has_background_work() {
                app.drain();
                assert!(Instant::now() < deadline);
                thread::sleep(Duration::from_millis(5));
            }

            assert_eq!(app.page, page_before, "page must not change");
            assert_eq!(app.focus, focus_before, "focus must not change");
            assert_eq!(app.active_tab, tab_before, "active_tab must not change");
            assert_eq!(
                app.job.is_some(),
                job_before,
                "job presence must not change"
            );
            assert_eq!(app.task_id, task_before, "task_id must not change");
            assert_eq!(app.status, status_before, "footer status must not change");
            match expected_freshness_kind {
                "fresh" => assert_eq!(
                    app.yara_freshness.get(&yara_key),
                    Some(&YaraFreshness::Fresh)
                ),
                "stale" => assert_eq!(
                    app.yara_freshness.get(&yara_key),
                    Some(&YaraFreshness::Stale)
                ),
                "unconfirmed" => assert!(matches!(
                    app.yara_freshness.get(&yara_key),
                    Some(YaraFreshness::Unconfirmed(_))
                )),
                _ => {}
            }
        };

    // 1) After Esc while Checking, Fresh result only updates marker.
    assert_marker_only(&mut app, "fresh", &|app| {
        app.yara_freshness
            .insert(yara_key.clone(), YaraFreshness::Checking);
        app.status = "用户状态保留".into();
        key(app, KeyCode::Esc);
    });

    // 2) While on another page (Page::Assets), Stale result only updates marker.
    std::fs::write(&rule, ALT_RULE).unwrap();
    assert_marker_only(&mut app, "stale", &|app| {
        app.switch_page(Page::Assets);
        app.status = "资源库状态保留".into();
    });

    // 3) While an analysis/check Job is running, Stale/Fresh/Error never cancels or replaces it.
    let (_tx_job, rx_job) = mpsc::channel::<WorkerEvent>();
    let running_job = Job::default();
    let cancel_flag = running_job.cancel.clone();
    app.task_id += 1;
    app.job = Some(running_job);
    app.receiver = Some(rx_job);
    app.page = Page::Analysis;
    app.status = "后台校验运行中".into();
    assert_marker_only(&mut app, "stale", &|_| {});
    assert!(!cancel_flag.load(Ordering::Relaxed));

    // Corrupt registry -> Unconfirmed marker only; running job and status untouched!
    let backup = std::fs::read(cache.join("yara-library.json")).unwrap();
    std::fs::write(cache.join("yara-library.json"), b"{bad").unwrap();
    assert_marker_only(&mut app, "unconfirmed", &|_| {});
    assert!(!cancel_flag.load(Ordering::Relaxed));
    std::fs::write(cache.join("yara-library.json"), backup).unwrap();
    app.job = None;
    app.receiver = None;

    // 4) Switching to Detail tab or History tab while a check is already in flight:
    // check completion must NOT steal tab, page, focus, or status.
    app.yara_freshness
        .insert(yara_key.clone(), YaraFreshness::Checking);
    app.schedule_yara_freshness_check_force();
    app.open_titled_detail_tab("详情页".into(), "detail body".into());
    let detail_tab = app.active_tab;
    let detail_status = app.status.clone();
    let deadline = Instant::now() + Duration::from_secs(5);
    while app.rules_page.has_background_work() {
        app.drain();
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(app.active_tab, detail_tab);
    assert_eq!(app.status, detail_status);
    assert_eq!(
        app.yara_freshness.get(&yara_key),
        Some(&YaraFreshness::Stale)
    );

    // Switch back to YARA tab and verify Ctrl+R re-run isn't disturbed by in-flight check.
    app.switch_result_tab(0);
    app.schedule_yara_freshness_check_force();
    ctrl_key(&mut app, KeyCode::Char('r'));
    assert!(app.job.is_some());
    settle_rules(&mut app);
    assert_eq!(
        app.yara_freshness.get(&yara_key),
        Some(&YaraFreshness::Fresh)
    );
    assert!(
        app.result().unwrap().rows[0]
            .iter()
            .any(|c| c.contains("hit_second"))
    );

    // 5) History tab open while check finishes: history tab stays active, status untouched.
    std::fs::write(&rule, VALID_RULE).unwrap();
    app.schedule_yara_freshness_check_force();
    app.open_history_tab(PathBuf::from("history.json"), first_result);
    let hist_tab = app.active_tab;
    let hist_status = app.status.clone();
    let deadline = Instant::now() + Duration::from_secs(5);
    while app.rules_page.has_background_work() {
        app.drain();
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(app.active_tab, hist_tab);
    assert_eq!(app.status, hist_status);
    assert!(app.history.is_some());
}

#[test]
fn n2_failed_lock_conflict_mutation_preserves_concurrent_check_and_stale_check_refreshes() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("cache");
    let rule = dir.path().join("ok.yar");
    std::fs::write(&rule, VALID_RULE).unwrap();
    crate::engine_service::yara_library_add(&cache, "ok", &rule).unwrap();

    let mut app = App::new(
        None,
        dir.path().join("symbols"),
        cache.clone(),
        Settings::default(),
    );
    app.switch_page(Page::Rules);
    settle_rules(&mut app);
    let check_version = app.rules_page.version;

    // Hold exclusive lock on yara-library.lock so toggle mutation fails with lock conflict.
    let lock_file = std::fs::File::options()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(cache.join("yara-library.lock"))
        .unwrap();
    lock_file.try_lock().unwrap();

    key(&mut app, KeyCode::Char(' '));
    settle_rules(&mut app);
    assert!(
        app.rules_page
            .error
            .as_deref()
            .is_some_and(|e| e.contains("正在更新")),
        "expected lock conflict error: {:?}",
        app.rules_page.error
    );
    assert_eq!(
        app.rules_page.version, check_version,
        "failed lock-conflict mutation must NOT bump version"
    );
    drop(lock_file);

    // Concurrent check captured at `check_version` MUST still be accepted!
    let checked =
        crate::engine_service::yara_library_check(&cache, Some("ok"), &Job::default()).unwrap();
    app.apply_yara_rules_checked(check_version, checked.clone(), Ok(checked));
    assert!(
        app.rules_page.sets[0].last_check.is_some(),
        "valid check must not be dropped after a failed mutation"
    );

    // Now test stale check dropped after a real mutation: must trigger refresh + notify user.
    let stale_version = app.rules_page.version.wrapping_sub(1);
    app.rules_page.sets[0].enabled = false; // deliberately out of sync with disk (enabled=true)
    app.apply_yara_rules_checked(stale_version, vec![], Ok(vec![]));
    assert!(app.status.contains("已变更"));
    assert!(app.rules_page.has_background_work());
    settle_rules(&mut app);
    assert!(
        app.rules_page.sets[0].enabled,
        "dropped stale check must refresh list from disk"
    );
}

#[test]
fn n3_freshness_dispatch_deduplicates_skips_non_yara_and_rules_page_and_joins_on_exit() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("cache");
    let image = dir.path().join("mem.raw");
    let rule = dir.path().join("scan.yar");
    std::fs::write(&image, b"prefix TUI_YARA_SENTINEL suffix").unwrap();
    std::fs::write(&rule, VALID_RULE).unwrap();
    crate::engine_service::yara_library_add(&cache, "scan", &rule).unwrap();

    let mut app = App::new(
        Some(image),
        dir.path().join("symbols"),
        cache,
        Settings {
            remote_symbols: false,
            ..Settings::default()
        },
    );
    app.page = Page::Analysis;
    app.select_plugin(Plugin::LinuxYarascan);
    app.analysis_options.yara_library = Some(crate::yara_library::YaraLibrarySelection::AllEnabled);
    app.activate_plugin(Plugin::LinuxYarascan);
    settle_rules(&mut app);

    // 1) Entering Rules page and refreshing Rules page must NOT dispatch freshness checks.
    app.rules_page.freshness_dispatch_count = 0;
    app.switch_page(Page::Rules);
    settle_rules(&mut app);
    key(&mut app, KeyCode::Char('r'));
    settle_rules(&mut app);
    assert_eq!(
        app.rules_page.freshness_dispatch_count, 0,
        "entering or refreshing Rules page must not hash rule files"
    );

    // 2) Saving parameters for a non-YARA plugin must NOT dispatch freshness checks.
    app.switch_page(Page::Analysis);
    settle_rules(&mut app);
    app.select_plugin(Plugin::Pslist);
    app.rules_page.freshness_dispatch_count = 0;
    app.windows_parameters();
    ctrl_key(&mut app, KeyCode::Enter);
    assert!(app.dialog.is_none());
    assert_eq!(
        app.rules_page.freshness_dispatch_count, 0,
        "non-YARA parameter save must not dispatch freshness check"
    );

    // 3) Activating a YARA plugin with an in-memory result dispatches EXACTLY ONE check,
    // and duplicate trigger before completion coalesces into the in-flight check.
    app.rules_page.freshness_dispatch_count = 0;
    app.activate_plugin(Plugin::LinuxYarascan);
    assert_eq!(
        app.rules_page.freshness_dispatch_count, 1,
        "one activation must dispatch exactly one freshness check"
    );
    // Duplicate trigger before check finishes must coalesce (still 1).
    app.schedule_current_yara_freshness_check();
    assert_eq!(
        app.rules_page.freshness_dispatch_count, 1,
        "duplicate request while check is running must coalesce"
    );

    // 4) release_worker cancels and joins the freshness worker cleanly on exit.
    app.release_worker(Duration::from_secs(2));
    assert!(!app.rules_page.has_background_work());
}

#[test]
fn n4_mouse_uncheck_missing_set_resets_field_to_mode() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = App::new(
        None,
        dir.path().join("symbols"),
        dir.path().join("cache"),
        Settings::default(),
    );
    app.page = Page::Analysis;
    app.select_plugin(Plugin::LinuxYarascan);
    app.rules_page.loaded = true;
    app.analysis_options.yara_library =
        Some(crate::yara_library::YaraLibrarySelection::Named(vec![
            "deleted_set".into(),
        ]));
    app.windows_parameters();
    let _frame = render(&app, 120, 32);
    let missing_rect = app
        .hits
        .borrow()
        .dump_fields
        .iter()
        .find(|(_, idx)| *idx == YARA_LIB_SET_FIELD_BASE)
        .expect("missing set hitbox")
        .0;
    click(&mut app, missing_rect.x + 1, missing_rect.y);
    assert!(matches!(
        &app.dialog,
        Some(Dialog::WindowsParameters {
            field: YARA_LIB_MODE_FIELD,
            yara_library,
            ..
        }) if yara_library.selected_sets.is_empty()
    ));
}

#[test]
fn review_concurrent_mutation_and_stale_query_do_not_drop_updates() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("cache");
    let rule = dir.path().join("a.yar");
    std::fs::write(&rule, VALID_RULE).unwrap();
    crate::engine_service::yara_library_add(&cache, "set_a", &rule).unwrap();

    let mut app = App::new(
        None,
        dir.path().join("symbols"),
        cache.clone(),
        Settings::default(),
    );
    app.switch_page(Page::Rules);
    settle_rules(&mut app);
    assert!(app.rules_page.sets[0].enabled);

    // 1) A check completes and bumps `version` while a toggle mutation captured the prior version.
    // The committed mutation must NOT be silently dropped.
    let v0 = app.rules_page.version;
    let pre_check_sets = app.rules_page.sets.clone();
    key(&mut app, KeyCode::Char(' ')); // spawns toggle mutation (enabled -> false) at v0
    app.apply_yara_rules_checked(v0, pre_check_sets.clone(), Ok(pre_check_sets));
    assert_eq!(app.rules_page.version, v0.wrapping_add(1));
    settle_rules(&mut app);
    assert!(app.rules_page.version >= v0.wrapping_add(2));
    assert!(
        !app.rules_page.sets[0].enabled,
        "committed mutation must still update UI and sync with disk after concurrent check"
    );

    // 2) An older-version query in flight must not block a newer refresh triggered by a stale check.
    let v1 = app.rules_page.version;
    app.refresh_rules_page(); // captures v1
    crate::engine_service::yara_library_set_enabled(&cache, "set_a", true).unwrap();
    app.rules_page.version = v1.wrapping_add(1);
    app.apply_yara_rules_checked(v1, vec![], Ok(vec![]));
    settle_rules(&mut app);
    assert!(
        app.rules_page.sets[0].enabled,
        "stale-version in-flight query must be superseded so disk state is refreshed"
    );
}

#[test]
fn review_rules_detail_escapes_control_characters_in_pane_and_dialog() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = App::new(
        None,
        dir.path().join("symbols"),
        dir.path().join("cache"),
        Settings::default(),
    );
    app.page = Page::Rules;
    app.rules_page.loaded = true;
    app.rules_page.error = Some("bad\x1b[31merr".into());
    app.rules_page.sets = vec![crate::yara_library::RuleSet {
        name: "ctrl".into(),
        path: dir.path().join("rules.yar"),
        enabled: true,
        added_at: 1_700_000_000,
        last_check: Some(crate::yara_library::CheckResult {
            rule_count: None,
            file_count: 1,
            sha256: None,
            fingerprint: vec![],
            error: Some("line1\n\x1b[31mRED_INJECT\x1b[0m".into()),
            warnings: vec!["warn\x1b[2Jclear".into()],
            checked_at: 1_700_000_100,
        }),
    }];

    let frame = render(&app, 120, 30);
    let rendered = screen(&frame, 120);
    assert!(!rendered.contains('\x1b'));
    assert!(rendered.contains("RED_INJECT"));

    key(&mut app, KeyCode::Char('d'));
    if let Some(Dialog::Detail { text, .. }) = &app.dialog {
        assert!(!text.contains('\x1b'));
        assert!(text.contains("RED_INJECT"));
        assert!(text.contains("warn"));
        assert!(text.contains("line1\n"));
    } else {
        panic!("expected Detail dialog");
    }
}

#[test]
fn review_yara_rule_path_input_esc_restores_import_dialog_without_leaking_back_dialog() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = App::new(
        None,
        dir.path().join("symbols"),
        dir.path().join("cache"),
        Settings::default(),
    );
    app.root = dir.path().to_path_buf();
    app.switch_page(Page::Rules);
    settle_rules(&mut app);

    key(&mut app, KeyCode::Char('a'));
    app.paste("my_rules");
    ctrl_key(&mut app, KeyCode::Char('o'));
    assert!(matches!(
        app.dialog,
        Some(Dialog::Files {
            kind: InputKind::YaraRulePath,
            ..
        })
    ));

    // Switch from file browser to manual path input via `p`, then cancel with Esc.
    key(&mut app, KeyCode::Char('p'));
    assert!(matches!(
        app.dialog,
        Some(Dialog::Input {
            kind: InputKind::YaraRulePath,
            ..
        })
    ));
    key(&mut app, KeyCode::Esc);
    assert!(matches!(
        &app.dialog,
        Some(Dialog::RulesImport { fields, .. }) if fields[0] == "my_rules"
    ));
    assert!(
        app.back_dialog.is_none(),
        "back_dialog must be consumed and not leak to subsequent dialogs"
    );

    // Closing RulesImport and then opening/closing Help must not resurrect RulesImport.
    key(&mut app, KeyCode::Esc);
    assert!(app.dialog.is_none());
    key(&mut app, KeyCode::Char('H'));
    assert!(matches!(app.dialog, Some(Dialog::Detail { .. })));
    key(&mut app, KeyCode::Esc);
    assert!(app.dialog.is_none());
}

#[test]
fn review_parameter_form_clamps_focus_on_load_and_guards_busy_import_and_inflight_activation() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("cache");
    let rule = dir.path().join("ok.yar");
    std::fs::write(&rule, VALID_RULE).unwrap();
    crate::engine_service::yara_library_add(&cache, "ok", &rule).unwrap();

    let mut app = App::new(
        None,
        dir.path().join("symbols"),
        cache.clone(),
        Settings::default(),
    );
    app.page = Page::Analysis;
    app.select_plugin(Plugin::LinuxYarascan);
    app.analysis_options.yara_library =
        Some(crate::yara_library::YaraLibrarySelection::Named(vec![
            "ok".into(),
        ]));

    // Before background load finishes, show loading indicator rather than "已缺失" or empty-library warning.
    app.windows_parameters();
    let loading_frame = render(&app, 120, 32);
    let loading_text = screen(&loading_frame, 120);
    assert!(loading_text.contains("正在加载规则库"));
    assert!(!loading_text.contains("已缺失"));

    // Simulate focus sitting on YARA_LIB_GOTO_RULES_FIELD when loaded non-empty sets arrive.
    if let Some(Dialog::WindowsParameters { field, .. }) = &mut app.dialog {
        *field = YARA_LIB_GOTO_RULES_FIELD;
    }
    settle_rules(&mut app);
    assert!(matches!(
        app.dialog,
        Some(Dialog::WindowsParameters {
            field: YARA_LIB_MODE_FIELD,
            ..
        })
    ));
    // Pressing Enter now cycles to next field instead of jumping to Page::Rules.
    key(&mut app, KeyCode::Enter);
    assert_eq!(app.page, Page::Analysis);
    assert!(app.dialog.is_some());
    key(&mut app, KeyCode::Esc);

    // busy_mutating() keeps an open RulesImport dialog alive with an inline error instead of discarding user input.
    app.switch_page(Page::Rules);
    settle_rules(&mut app);
    key(&mut app, KeyCode::Char(' ')); // start background toggle mutation
    if app.rules_page.busy_mutating() {
        app.open_rules_import();
        if let Some(Dialog::RulesImport { fields, .. }) = &mut app.dialog {
            fields[0] = "draft_name".into();
            fields[1] = rule.display().to_string();
        }
        ctrl_key(&mut app, KeyCode::Enter);
        assert!(matches!(
            &app.dialog,
            Some(Dialog::RulesImport { fields, error, .. })
                if fields[0] == "draft_name" && error.contains("操作进行中")
        ));
        key(&mut app, KeyCode::Esc);
    }
    settle_rules(&mut app);

    // activate_plugin when another request for the same plugin is in flight must not mark unbound draft_key Checking.
    app.switch_page(Page::Analysis);
    app.select_plugin(Plugin::LinuxYarascan);
    app.analysis_options.yara_library = Some(crate::yara_library::YaraLibrarySelection::AllEnabled);
    let draft_key = app.request_key();
    let dummy_result = Arc::new(store::Results {
        plugin: Plugin::LinuxYarascan.name().into(),
        columns: Vec::new(),
        rows: Vec::new(),
        complete: true,
        diagnostics: Vec::new(),
        banner: String::new(),
        symbol: String::new(),
        page_table: 0,
        historical: false,
        system: "linux".into(),
        kernel_identity: serde_json::Value::Null,
    });
    app.results.insert(draft_key.clone(), dummy_result);
    app.yara_result_snapshots.insert(
        draft_key.clone(),
        YaraResultSnapshot {
            selection: crate::yara_library::YaraLibrarySelection::AllEnabled,
            manifest: crate::yara_library::SourceManifest {
                sets: vec![],
                files: vec![],
            },
        },
    );
    app.yara_freshness
        .insert(draft_key.clone(), YaraFreshness::Fresh);
    // Simulate a different request for LinuxYarascan currently in flight.
    app.job = Some(Job::default());
    app.active_request = Some(Execution {
        plugin: Plugin::LinuxYarascan,
        key: format!("{}:other_request", Plugin::LinuxYarascan.name()),
        parameters: "other".into(),
        snapshot: ExecutionSnapshot {
            force: false,
            plugin: Plugin::LinuxYarascan,
            options: crate::analysis::Options::default(),
            dump: None,
        },
    });
    app.activate_plugin(Plugin::LinuxYarascan);
    assert_eq!(
        app.yara_freshness.get(&draft_key),
        Some(&YaraFreshness::Fresh),
        "unbound draft_key must not be marked Checking while another request for the plugin is in flight"
    );
    app.job = None;
    app.active_request = None;
}

#[test]
fn yara_detail_text_renders_escaped_tags_and_meta() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = App::new(
        None,
        dir.path().join("symbols"),
        dir.path().join("cache"),
        Settings::default(),
    );
    app.page = Page::Analysis;
    app.select_plugin(Plugin::LinuxYarascan);
    let key = app.request_key();
    let result = Arc::new(store::Results {
        plugin: Plugin::LinuxYarascan.name().into(),
        columns: vec![
            "Offset".into(),
            "Rule".into(),
            "Component".into(),
            "Value".into(),
        ],
        rows: vec![
            vec![
                "0x100".into(),
                "set_a:malware".into(),
                "$a".into(),
                "4d 5a".into(),
            ],
            vec![
                "0x200".into(),
                "plain_rule".into(),
                "$b".into(),
                "90 90".into(),
            ],
        ],
        complete: true,
        diagnostics: Vec::new(),
        banner: String::new(),
        symbol: String::new(),
        page_table: 0,
        historical: false,
        system: "linux".into(),
        kernel_identity: serde_json::json!({
            "yara_rule_metadata": {
                "set_a:malware": {
                    "tags": ["c2", "bad\u{1b}[31mtag"],
                    "meta": {
                        "author": "zero\u{1b}[2Jteam",
                        "severity": 9,
                        "refs": ["T1055", "T1059"]
                    }
                }
            }
        }),
    });
    app.results.insert(key.clone(), result);
    app.bind_plugin_request(Plugin::LinuxYarascan, key);
    app.row = 0;
    let detail = app.detail_text();
    assert!(
        detail.contains("规则标签 (Tags): c2, bad\\u{1b}[31mtag"),
        "{detail}"
    );
    assert!(detail.contains("规则元信息 (Meta):"), "{detail}");
    assert!(detail.contains("author: zero\\u{1b}[2Jteam"), "{detail}");
    assert!(detail.contains("severity: 9"), "{detail}");
    assert!(detail.contains("refs: T1055, T1059"), "{detail}");
    assert!(!detail.contains('\u{1b}'));

    // Row without metadata entry does not append metadata sections.
    app.row = 1;
    let plain_detail = app.detail_text();
    assert!(!plain_detail.contains("规则标签"));
    assert!(!plain_detail.contains("规则元信息"));
}

#[test]
fn yara_vma_and_vad_inspector_jump_uses_pid_user_space() {
    for (plugin, columns, row, expected_addr) in [
        (
            Plugin::Vmayarascan,
            vec![
                "PID",
                "Process",
                "Rule",
                "Component",
                "Start",
                "End",
                "Address",
                "Match",
                "Hex",
            ],
            vec![
                "4242",
                "implant",
                "demo",
                "$a",
                "0x7f000000",
                "0x7f010000",
                "0x7f001234",
                "MZ",
                "4d 5a",
            ],
            0x7f00_1234u64,
        ),
        (
            Plugin::VmaRegExScan,
            vec!["PID", "Process", "Offset", "Text", "Hex"],
            vec!["4242", "implant", "0x7f005678", "hit", "68 69 74"],
            0x7f00_5678u64,
        ),
        (
            Plugin::WinVadyarascan,
            vec![
                "PID",
                "Process",
                "Rule",
                "Component",
                "Start",
                "End",
                "Address",
                "Match",
                "Hex",
            ],
            vec![
                "4242",
                "implant.exe",
                "demo",
                "$a",
                "0x140000000",
                "0x140010000",
                "0x140002345",
                "MZ",
                "4d 5a",
            ],
            0x1_4000_2345u64,
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut app = App::new(
            None,
            dir.path().join("symbols"),
            dir.path().join("cache"),
            Settings::default(),
        );
        app.page = Page::Analysis;
        app.select_plugin(plugin);
        let key = app.request_key();
        let result = Arc::new(store::Results {
            plugin: plugin.name().into(),
            columns: columns.into_iter().map(String::from).collect(),
            rows: vec![row.into_iter().map(String::from).collect()],
            complete: true,
            diagnostics: Vec::new(),
            banner: String::new(),
            symbol: String::new(),
            page_table: 0,
            historical: false,
            system: if plugin.is_windows() {
                "windows".into()
            } else {
                "linux".into()
            },
            kernel_identity: serde_json::Value::Null,
        });
        app.results.insert(key.clone(), result);
        app.bind_plugin_request(plugin, key);
        app.row = 0;

        app.open_memory_inspector_from_row();
        let query = app
            .inspector_query
            .as_ref()
            .expect("inspector query should be launched");
        assert_eq!(
            query.space,
            crate::inspector::SpaceKind::Pid,
            "plugin {} must inspect user-mode hit in SpaceKind::Pid",
            plugin.name()
        );
        assert_eq!(query.pid, Some(4242));
        assert_eq!(query.address, Some(expected_addr));
    }
}
