//! Demo data, created exactly as a real client would: through the gate and the nodes with
//! the SDK. The platform never sees any of the case contents below.

use crate::Running;
use haystash_core::DocChange;
use haystash_sdk::{Platform, Session};
use serde_json::{json, Map, Value};

pub const DEMO_PASSWORD: &str = "casefile-demo-2026";

fn obj(v: Value) -> Map<String, Value> {
    v.as_object().cloned().unwrap_or_default()
}

pub async fn seed(run: &Running) -> Result<(), haystash_sdk::Error> {
    let http = haystash_sdk::transport::native::Native::new(std::time::Duration::from_secs(15));
    let p = Platform::new(&run.base_url, http);
    let net = run.state.net.clone();
    let admin = |path: &str, body: Value| {
        let c = haystash_gate::tls::http_client()
            .put(format!("{}{path}", run.base_url))
            .header("x-admin-token", &run.admin_token)
            .json(&body);
        async move { c.send().await.ok() }
    };
    admin("/gate/v1/admin/policy", json!({ "offline_grace_minutes": 60, "max_unlocks_per_minute": 60, "max_recoveries_per_day": 500, "invite_only": false, "session_hours": 168, "lock_after_failed_logins": 10, "allow_escape_hatch": true })).await;

    let people = [
        ("Alice Moreno", "alice@moreno-chen.law", "Managing partner"),
        ("Bob Chen", "bob@moreno-chen.law", "Partner"),
        ("Carol Diaz", "carol@moreno-chen.law", "Paralegal"),
        ("Dave Patel", "dave@moreno-chen.law", "New associate"),
    ];
    let mut users = vec![];
    let mut demo = vec![];
    for (name, email, title) in people {
        let (s, code) =
            Session::signup(&p, &net, email, name, DEMO_PASSWORD, "Seeding script").await?;
        demo.push(json!({ "name": name, "email": email, "title": title, "password": DEMO_PASSWORD, "recovery_code": code.display() }));
        users.push(s);
    }
    let (alice, rest) = users.split_first_mut().unwrap();
    let space = alice.create_space("Moreno & Chen LLP").await?;
    p.call(
        "POST",
        "/api/workspaces",
        Some(&alice.session),
        Some(json!({ "id": space, "name": "Moreno & Chen LLP" })),
    )
    .await?;
    for (i, role) in [(0usize, "admin"), (1, "member")] {
        let email = rest[i].email.clone();
        p.call(
            "POST",
            &format!("/api/workspaces/{space}/members"),
            Some(&alice.session),
            Some(json!({ "email": email, "role": role })),
        )
        .await?;
        alice.add_member(&space, &email, role).await?;
        p.call(
            "POST",
            &format!("/api/workspaces/{space}/members/{}/shared", rest[i].user_id),
            Some(&alice.session),
            None,
        )
        .await?;
    }
    let (index, _) = alice.space_index(&space).unwrap();
    let cases = [
        ("harlow", "Harlow v. Brightline Logistics", "Maya Harlow", "Employment", "open",
         "Wrongful termination after reporting unpaid overtime. Supervisor allegedly deleted timesheets on March 14.",
         vec![("Intake call", "Client reports supervisor deleted overtime records on 3/14. She kept photos of the paper sign-in sheet. Privileged — do not forward."),
              ("Damages estimate", "Back pay approx. $38,400 plus liquidated damages. Ask client for 2024 W-2.")],
         vec![("Send litigation hold letter to Brightline", false), ("Request personnel file", true)]),
        ("pike", "Estate of Gordon Pike", "Ruth Pike (executor)", "Probate", "open",
         "Contested estate. Two nephews dispute a 2023 codicil that moved the lake house out of the residuary estate.",
         vec![("Codicil concerns", "Codicil witnessed by the caregiver who benefits from it. Possible undue influence claim."),
              ("Asset list", "Lake house (Cass County), brokerage account ending 4471, 1967 Mustang.")],
         vec![("File petition for probate", true), ("Order medical records from 2023", false)]),
        ("okafor", "Okafor family petition", "Chinedu Okafor", "Immigration", "open",
         "I-130 petition for spouse. RFE received asking for proof of bona fide marriage.",
         vec![("RFE response plan", "Joint lease, shared bank statements, 14 dated photos. Affidavits from two friends."),
              ("Sensitive", "Client's passport number A4927731 and A-number on file in the physical folder only.")],
         vec![("Draft RFE response", false)]),
        ("lindqvist", "Lindqvist mediation", "Sara Lindqvist", "Family", "closed",
         "Divorce mediation concluded. Parenting plan signed; property settlement filed.",
         vec![("Closing memo", "Parenting plan: alternating weeks, holidays split. Spousal support waived.")],
         vec![("Archive file", true)]),
    ];
    for (id, title, client, practice, status, summary, notes, tasks) in cases {
        let stream = alice.create_child(&index, "cases", id, obj(json!({ "title": title, "client": client, "practice": practice, "status": status, "opened": haystash_core::hlc::now_ms() }))).await?;
        let mut ch = vec![DocChange::set(
            "info",
            "case",
            obj(json!({ "summary": summary, "client": client, "title": title })),
        )];
        ch.extend(notes.iter().enumerate().map(|(i, (t, b))| {
            DocChange::set(
                "notes",
                &format!("n{i}"),
                obj(json!({ "title": t, "body": b, "at": haystash_core::hlc::now_ms() })),
            )
        }));
        ch.extend(tasks.iter().enumerate().map(|(i, (t, d))| {
            DocChange::set(
                "tasks",
                &format!("t{i}"),
                obj(json!({ "title": t, "done": d })),
            )
        }));
        alice.write(&stream, ch)?;
        alice.sync(&stream).await?;
    }
    // Bob receives the workspace key through his sealed mailbox and adds a note.
    let bob = &mut rest[0];
    bob.receive().await?;
    let (bindex, _) = bob
        .space_index(&space)
        .ok_or_else(|| haystash_sdk::Error::Protocol("bob has no key".into()))?;
    bob.sync(&bindex).await?;
    let harlow = bob
        .replica(&bindex)?
        .store
        .get("cases", "harlow")
        .and_then(|d| d.get("stream").and_then(|s| s.as_str().map(String::from)))
        .unwrap();
    bob.sync(&harlow).await?;
    bob.write(&harlow, vec![DocChange::set("notes", "bob1", obj(json!({ "title": "Opposing counsel", "body": "Brightline is represented by Feld & Ames. They proposed early mediation in June.", "at": haystash_core::hlc::now_ms() })))])?;
    bob.sync(&harlow).await?;
    rest[1].receive().await?;
    std::fs::write(
        run.state.data_dir.join("demo.json"),
        serde_json::to_string_pretty(&demo).unwrap(),
    )
    .map_err(|e| haystash_sdk::Error::Protocol(e.to_string()))?;
    Ok(())
}
