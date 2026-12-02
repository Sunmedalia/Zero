//! Process image provenance (ghosting / delete-pending images) and job
//! object membership.
use super::*;

impl Windows<'_> {
    /// windows.processghosting: processes whose image file object or mapped executable VAD
    /// is delete-pending, delete-on-close, or backs no section, as process ghosting leaves it.
    pub(super) fn processghosting(&self, p: &Process, r: &mut Results, job: &Job) -> Result<()> {
        let mut seen_files = HashSet::new();
        if self.vm.isf.has_field("_EPROCESS", "ImageFilePointer") {
            let file = self.number(p.address, "_EPROCESS", "ImageFilePointer")?;
            if file != 0 {
                ensure!(self.vm.kernel(file), "无效 ImageFilePointer");
                // A stale pointer can land on reused pool; require a File object.
                if let Ok(body) = self.vm.isf.offset("_OBJECT_HEADER", "Body") {
                    let header = file.checked_sub(body).context("对象头下溢")?;
                    let kind = self.object_type(header, &self.object_header_layout())?;
                    ensure!(
                        kind == "File",
                        "ImageFilePointer 指向 {kind} 对象，不是 File"
                    );
                }
                let pending = self.number(file, "_FILE_OBJECT", "DeletePending")? != 0;
                let pointers = self.number(file, "_FILE_OBJECT", "SectionObjectPointer")?;
                let (data, image) = if pointers == 0 {
                    (0, 0)
                } else {
                    (
                        self.number(pointers, "_SECTION_OBJECT_POINTERS", "DataSectionObject")?,
                        self.number(pointers, "_SECTION_OBJECT_POINTERS", "ImageSectionObject")?,
                    )
                };
                let mut reasons = Vec::new();
                if pending {
                    reasons.push("DeletePending");
                }
                if data == 0 && image == 0 {
                    reasons.push("NoSectionObjects");
                }
                if !reasons.is_empty() {
                    seen_files.insert(file);
                    let path = self
                        .field(file, "_FILE_OBJECT", "FileName")
                        .and_then(|name| self.vm.unicode(name))
                        .unwrap_or_default();
                    r.rows.push(vec![
                        p.pid.to_string(),
                        p.name.clone(),
                        hex(file),
                        pending.to_string(),
                        hex(data),
                        hex(image),
                        path,
                        reasons.join(","),
                    ]);
                }
            }
        }
        // VAD-level Process Ghosting / DeleteOnClose checks (works on pre-Win10 too).
        if self.vm.isf.has_field("_EPROCESS", "VadRoot")
            && self.vm.isf.has_field("_CONTROL_AREA", "FilePointer")
        {
            let layout = self.vad_layout();
            let has_delete_on_close = self
                .vm
                .isf
                .field("_CONTROL_AREA", "u.Flags.DeleteOnClose")
                .is_ok();
            let vads = self.vads_partial(p, job, Some(r))?;
            for vad in vads.into_iter().filter(|v| !v.private) {
                job.check()?;
                let (control, file) = match self.vad_control_and_file(vad.address, &layout) {
                    Ok(pair) => pair,
                    Err(e) => {
                        Self::issue(
                            r,
                            format!("PID {} ghosting VAD {:#x}", p.pid, vad.address),
                            e,
                        );
                        continue;
                    }
                };
                if control == 0 {
                    continue;
                }
                let delete_on_close = has_delete_on_close
                    && self
                        .number(control, "_CONTROL_AREA", "u.Flags.DeleteOnClose")
                        .is_ok_and(|flag| flag != 0);
                let delete_pending = file != 0
                    && self
                        .number(file, "_FILE_OBJECT", "DeletePending")
                        .is_ok_and(|flag| flag != 0);
                let path = if !vad.path.is_empty() {
                    vad.path
                } else if file != 0 {
                    self.field(file, "_FILE_OBJECT", "FileName")
                        .and_then(|name| self.vm.unicode(name))
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                let is_executable_image = {
                    let lower = path.to_ascii_lowercase();
                    lower.ends_with(".exe") || lower.ends_with(".dll")
                };
                let mut reasons = Vec::new();
                if delete_on_close && is_executable_image {
                    reasons.push("VadDeleteOnClose");
                }
                if delete_pending {
                    reasons.push("VadDeletePending");
                }
                if reasons.is_empty() {
                    continue;
                }
                if file != 0 && !seen_files.insert(file) {
                    continue;
                }
                let (data, image) = if file != 0
                    && let Ok(pointers) = self.number(file, "_FILE_OBJECT", "SectionObjectPointer")
                    && pointers != 0
                    && self.vm.kernel(pointers)
                {
                    (
                        self.number(pointers, "_SECTION_OBJECT_POINTERS", "DataSectionObject")
                            .unwrap_or(0),
                        self.number(pointers, "_SECTION_OBJECT_POINTERS", "ImageSectionObject")
                            .unwrap_or(0),
                    )
                } else {
                    (0, 0)
                };
                r.rows.push(vec![
                    p.pid.to_string(),
                    p.name.clone(),
                    hex(file),
                    delete_pending.to_string(),
                    hex(data),
                    hex(image),
                    path,
                    reasons.join(","),
                ]);
            }
        }
        Ok(())
    }
    /// windows.joblinks: the job object each process belongs to.
    pub(super) fn joblink(&self, p: &Process, r: &mut Results) -> Result<()> {
        let job = self.number(p.address, "_EPROCESS", "Job")?;
        if job == 0 {
            return Ok(());
        }
        ensure!(self.vm.kernel(job), "无效 Job 指针");
        let session = if self.vm.isf.field("_EJOB", "SessionId").is_ok() {
            self.number(job, "_EJOB", "SessionId")?.to_string()
        } else {
            String::new()
        };
        r.rows.push(vec![
            hex(job),
            session,
            self.number(job, "_EJOB", "ActiveProcesses")?.to_string(),
            self.number(job, "_EJOB", "TotalProcesses")?.to_string(),
            p.pid.to_string(),
            p.name.clone(),
        ]);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{K, fixture, image, put};
    use super::*;
    use serde_json::json;
    fn field(offset: u64, ty: &str) -> serde_json::Value {
        json!({"offset":offset,"type":{"kind":"base","name":ty}})
    }
    fn prepare() -> (Vec<u8>, Isf) {
        let (b, mut isf) = fixture();
        isf.data["base_types"]["u32"] = json!({"size":4});
        isf.data["base_types"]["u8"] = json!({"size":1});
        let eprocess = &mut isf.data["user_types"]["_EPROCESS"]["fields"];
        eprocess["ImageFilePointer"] = field(144, "pointer");
        eprocess["Job"] = field(152, "pointer");
        isf.data["user_types"]["_FILE_OBJECT"] = json!({"size":64,"fields":{
            "DeletePending":field(8,"u8"),"SectionObjectPointer":field(16,"pointer"),
            "FileName":{"offset":24,"type":{"kind":"struct","name":"_UNICODE_STRING"}},
        }});
        isf.data["user_types"]["_SECTION_OBJECT_POINTERS"] = json!({"size":24,"fields":{
            "DataSectionObject":field(0,"pointer"),"ImageSectionObject":field(8,"pointer"),
        }});
        isf.data["user_types"]["_EJOB"] = json!({"size":32,"fields":{
            "ActiveProcesses":field(0,"u32"),"TotalProcesses":field(4,"u32"),"SessionId":field(8,"u32"),
        }});
        (b, isf)
    }
    fn engine<'a>(img: &'a Image, isf: &'a Isf) -> Windows<'a> {
        Windows {
            vm: Memory::new(img, 0x1000, isf, None),
            base: K,
            pdb: PdbIdentity::from_isf(isf).unwrap(),
        }
    }
    #[test]
    fn ghosted_images_are_flagged_and_normal_images_skipped() {
        let (mut b, isf) = prepare();
        // System (K+0x1000) has no image; child (K+0x2000) maps a delete-
        // pending file object at K+0x4000 that backs no sections.
        put(&mut b, 0xa000 + 144, K + 0x4000);
        b[0xc008] = 1;
        put(&mut b, 0xc010, K + 0x4100);
        let img = image(&b);
        let r = engine(&img, &isf)
            .run(
                Plugin::WinProcessghosting,
                &Options::default(),
                &Job::default(),
            )
            .unwrap();
        assert!(r.complete, "{:?}", r.diagnostics);
        assert_eq!(r.rows.len(), 1);
        assert_eq!(&r.rows[0][..4], ["8", "child", &hex(K + 0x4000), "true"]);
        assert_eq!(r.rows[0][7], "DeletePending,NoSectionObjects");
        // A normal image (not pending, image section present) is not reported.
        b[0xc008] = 0;
        put(&mut b, 0xc108, K + 0x5000);
        let img = image(&b);
        let r = engine(&img, &isf)
            .run(
                Plugin::WinProcessghosting,
                &Options::default(),
                &Job::default(),
            )
            .unwrap();
        assert!(r.rows.is_empty());
    }
    #[test]
    fn job_members_report_counts_and_session() {
        let (mut b, isf) = prepare();
        put(&mut b, 0xa000 + 152, K + 0x6000);
        b[0xe000..0xe004].copy_from_slice(&1u32.to_le_bytes());
        b[0xe004..0xe008].copy_from_slice(&3u32.to_le_bytes());
        b[0xe008..0xe00c].copy_from_slice(&2u32.to_le_bytes());
        let img = image(&b);
        let r = engine(&img, &isf)
            .run(Plugin::WinJoblinks, &Options::default(), &Job::default())
            .unwrap();
        assert!(r.complete, "{:?}", r.diagnostics);
        assert_eq!(
            r.rows,
            [[
                hex(K + 0x6000),
                "2".into(),
                "1".into(),
                "3".into(),
                "8".into(),
                "child".into()
            ]
            .to_vec()]
        );
    }
    #[test]
    fn vad_level_delete_on_close_and_delete_pending_work_without_image_file_pointer() {
        let (mut b, mut isf) = prepare();
        // 模拟旧版 Windows（无 _EPROCESS.ImageFilePointer），仍须检出 VAD 级 Ghosting。
        isf.data["user_types"]["_EPROCESS"]["fields"]
            .as_object_mut()
            .unwrap()
            .remove("ImageFilePointer");
        let ptr = |offset| json!({"offset":offset,"type":{"kind":"pointer"}});
        let u64f = |offset| json!({"offset":offset,"type":{"kind":"base","name":"u64"}});
        let bit = |pos, len| json!({"offset":0,"type":{"kind":"bitfield","bit_position":pos,"bit_length":len,"type":{"kind":"base","name":"u32"}}});
        isf.data["user_types"]["_EPROCESS"]["fields"]["VadRoot"] = ptr(120);
        isf.data["user_types"]["_RTL_BALANCED_NODE"] = json!({
            "size": 24,
            "fields": {"LeftChild": ptr(0), "RightChild": ptr(8), "ParentValue": ptr(16)}
        });
        isf.data["user_types"]["_MMVAD_SHORT"] = json!({
            "size": 56,
            "fields": {
                "VadNode": {"offset": 0, "type": {"kind": "struct", "name": "_RTL_BALANCED_NODE"}},
                "StartingVpn": u64f(24),
                "EndingVpn": u64f(32),
                "u": {"offset": 40, "type": {"kind": "struct", "name": "_MMVAD_FLAGS"}}
            }
        });
        isf.data["user_types"]["_MMVAD"] = json!({"size": 64, "fields": {"Subsection": ptr(56)}});
        isf.data["user_types"]["_MMVAD_FLAGS"] = json!({
            "size": 16,
            "fields": {"Protection": u64f(0), "PrivateMemory": u64f(8)}
        });
        isf.data["user_types"]["_SUBSECTION"] =
            json!({"size": 16, "fields": {"ControlArea": ptr(0)}});
        isf.data["user_types"]["_MMSECTION_FLAGS"] =
            json!({"size": 4, "fields": {"DeleteOnClose": bit(12, 1)}});
        isf.data["user_types"]["_CONTROL_AREA_U"] = json!({
            "size": 4,
            "fields": {"Flags": {"offset": 0, "type": {"kind": "struct", "name": "_MMSECTION_FLAGS"}}}
        });
        isf.data["user_types"]["_CONTROL_AREA"] = json!({
            "size": 24,
            "fields": {
                "FilePointer": ptr(8),
                "u": {"offset": 16, "type": {"kind": "union", "name": "_CONTROL_AREA_U"}}
            }
        });
        isf.invalidate_layouts();

        // child (0xa000) VadRoot -> K+0x1e000 (物理 0x26000) -> Subsection K+0x1e100 -> ControlArea K+0x1e200 -> FILE_OBJECT K+0x1e300。
        put(&mut b, 0xa000 + 120, K + 0x1e000);
        put(&mut b, 0x26000 + 16, K + 0x1e000); // ParentValue
        put(&mut b, 0x26000 + 24, 0x10);
        put(&mut b, 0x26000 + 32, 0x10);
        put(&mut b, 0x26000 + 40, 7); // PAGE_EXECUTE_WRITECOPY
        put(&mut b, 0x26000 + 48, 0); // non-private
        put(&mut b, 0x26000 + 56, K + 0x1e100); // Subsection
        put(&mut b, 0x26100, K + 0x1e200); // ControlArea
        put(&mut b, 0x26208, K + 0x1e300); // FilePointer
        b[0x26210..0x26214].copy_from_slice(&(1u32 << 12).to_le_bytes()); // DeleteOnClose=1
        b[0x26308] = 1; // DeletePending=1
        let name: Vec<u8> = r"\Temp\ghost.exe"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        b[0x26318..0x2631a].copy_from_slice(&(name.len() as u16).to_le_bytes());
        b[0x2631a..0x2631c].copy_from_slice(&((name.len() + 2) as u16).to_le_bytes());
        put(&mut b, 0x26320, K + 0x1e400);
        b[0x26400..0x26400 + name.len()].copy_from_slice(&name);

        let img = image(&b);
        let r = engine(&img, &isf)
            .run(
                Plugin::WinProcessghosting,
                &Options::default(),
                &Job::default(),
            )
            .unwrap();
        assert!(r.complete, "{:?}", r.diagnostics);
        assert_eq!(r.rows.len(), 1);
        assert_eq!(r.rows[0][0], "8");
        assert_eq!(r.rows[0][2], hex(K + 0x1e300));
        assert_eq!(r.rows[0][3], "true");
        assert_eq!(r.rows[0][6], r"\Temp\ghost.exe");
        assert_eq!(r.rows[0][7], "VadDeleteOnClose,VadDeletePending");
    }

    #[test]
    fn normal_image_file_pointer_does_not_mask_vad_delete_on_close() {
        let (mut b, mut isf) = prepare();
        let ptr = |offset| json!({"offset":offset,"type":{"kind":"pointer"}});
        let u64f = |offset| json!({"offset":offset,"type":{"kind":"base","name":"u64"}});
        let bit = |pos, len| json!({"offset":0,"type":{"kind":"bitfield","bit_position":pos,"bit_length":len,"type":{"kind":"base","name":"u32"}}});
        isf.data["user_types"]["_EPROCESS"]["fields"]["VadRoot"] = ptr(120);
        isf.data["user_types"]["_RTL_BALANCED_NODE"] = json!({
            "size": 24,
            "fields": {"LeftChild": ptr(0), "RightChild": ptr(8), "ParentValue": ptr(16)}
        });
        isf.data["user_types"]["_MMVAD_SHORT"] = json!({
            "size": 56,
            "fields": {
                "VadNode": {"offset": 0, "type": {"kind": "struct", "name": "_RTL_BALANCED_NODE"}},
                "StartingVpn": u64f(24),
                "EndingVpn": u64f(32),
                "u": {"offset": 40, "type": {"kind": "struct", "name": "_MMVAD_FLAGS"}}
            }
        });
        isf.data["user_types"]["_MMVAD"] = json!({"size": 64, "fields": {"Subsection": ptr(56)}});
        isf.data["user_types"]["_MMVAD_FLAGS"] = json!({
            "size": 16,
            "fields": {"Protection": u64f(0), "PrivateMemory": u64f(8)}
        });
        isf.data["user_types"]["_SUBSECTION"] =
            json!({"size": 16, "fields": {"ControlArea": ptr(0)}});
        isf.data["user_types"]["_MMSECTION_FLAGS"] =
            json!({"size": 4, "fields": {"DeleteOnClose": bit(12, 1)}});
        isf.data["user_types"]["_CONTROL_AREA_U"] = json!({
            "size": 4,
            "fields": {"Flags": {"offset": 0, "type": {"kind": "struct", "name": "_MMSECTION_FLAGS"}}}
        });
        isf.data["user_types"]["_CONTROL_AREA"] = json!({
            "size": 24,
            "fields": {
                "FilePointer": ptr(8),
                "u": {"offset": 16, "type": {"kind": "union", "name": "_CONTROL_AREA_U"}}
            }
        });
        isf.invalidate_layouts();

        // Win10+ 场景：_EPROCESS.ImageFilePointer 指向正常 _FILE_OBJECT（DeletePending=0 且 ImageSectionObject!=0），
        // 同一个 _FILE_OBJECT 在主映像 VAD 的 _CONTROL_AREA 上置位 DeleteOnClose=1，必须仍能检出 VadDeleteOnClose。
        let file_va = K + 0x1e300;
        put(&mut b, 0xa000 + 144, file_va); // _EPROCESS.ImageFilePointer
        put(&mut b, 0xa000 + 120, K + 0x1e000); // _EPROCESS.VadRoot
        put(&mut b, 0x26000 + 16, K + 0x1e000);
        put(&mut b, 0x26000 + 24, 0x10);
        put(&mut b, 0x26000 + 32, 0x10);
        put(&mut b, 0x26000 + 40, 7);
        put(&mut b, 0x26000 + 48, 0);
        put(&mut b, 0x26000 + 56, K + 0x1e100); // Subsection
        put(&mut b, 0x26100, K + 0x1e200); // ControlArea
        put(&mut b, 0x26208, file_va); // ControlArea.FilePointer == ImageFilePointer
        b[0x26210..0x26214].copy_from_slice(&(1u32 << 12).to_le_bytes()); // DeleteOnClose=1
        b[0x26308] = 0; // DeletePending=0
        put(&mut b, 0x26310, K + 0x1e500); // SectionObjectPointer
        put(&mut b, 0x26508, K + 0x1e200); // ImageSectionObject != 0
        let name: Vec<u8> = r"\Temp\main.exe"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        b[0x26318..0x2631a].copy_from_slice(&(name.len() as u16).to_le_bytes());
        b[0x2631a..0x2631c].copy_from_slice(&((name.len() + 2) as u16).to_le_bytes());
        put(&mut b, 0x26320, K + 0x1e400);
        b[0x26400..0x26400 + name.len()].copy_from_slice(&name);

        let img = image(&b);
        let r = engine(&img, &isf)
            .run(
                Plugin::WinProcessghosting,
                &Options::default(),
                &Job::default(),
            )
            .unwrap();
        assert!(r.complete, "{:?}", r.diagnostics);
        assert_eq!(r.rows.len(), 1);
        assert_eq!(r.rows[0][2], hex(file_va));
        assert_eq!(r.rows[0][3], "false");
        assert_eq!(r.rows[0][6], r"\Temp\main.exe");
        assert_eq!(r.rows[0][7], "VadDeleteOnClose");
    }
}
