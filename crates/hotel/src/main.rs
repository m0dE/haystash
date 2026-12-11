//! `haystash-hotel demo --store URL --dir DIR`: the example, told as a short story against a
//! running store. Exits with an error if two front desks ever disagree.

use haystash_hotel::{Change, FrontDesk, Reservation};
use std::path::PathBuf;

fn arg(name: &str) -> Option<String> {
    let mut args = std::env::args();
    args.find(|a| a == name).and_then(|_| args.next())
}

fn book(id: &str, guest: &str, room: u32, from: u32, to: u32) -> Change {
    Change::Book {
        id: id.into(),
        guest: guest.into(),
        email: format!("{}@example.com", guest.to_lowercase().replace(' ', ".")),
        room,
        from,
        to,
    }
}

fn show(name: &str, desk: &FrontDesk) {
    println!("  {name} sees {} bookings:", desk.hotel.bookings.len());
    for (id, b) in &desk.hotel.bookings {
        let room = b.room.map_or("no room".into(), |r| format!("room {r}"));
        println!(
            "    {id:<18} {:<16} {room:<8} nights {}..{} {:?}",
            b.guest, b.from, b.to, b.stay
        );
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().nth(1).as_deref() != Some("demo") {
        eprintln!("usage: haystash-hotel demo --store URL --dir DIR");
        std::process::exit(2);
    }
    let store = arg("--store").unwrap_or_else(|| "http://127.0.0.1:7800".into());
    let dir = PathBuf::from(arg("--dir").unwrap_or_else(|| "hotel-demo".into()));
    let (lobby_dir, office_dir, new_dir) = (dir.join("lobby"), dir.join("office"), dir.join("new"));
    for d in [&lobby_dir, &office_dir, &new_dir] {
        std::fs::create_dir_all(d)?;
    }

    println!("1. The lobby creates the hotel (4 rooms). The office joins with a typed code.");
    let (mut lobby, root) = FrontDesk::create(&lobby_dir, &store, 4).await?;
    lobby.sync().await?;
    let mut office = lobby.admit(&office_dir, true).await?;
    office.sync().await?;

    println!("2. Both take a booking for room 1, nights 3..5, before either has synced.");
    lobby.write(&book("lobby-1", "Ada Lovelace", 1, 3, 5))?;
    office.write(&book("office-1", "Alan Turing", 1, 3, 5))?;
    lobby.sync().await?;
    office.sync().await?;
    lobby.sync().await?;
    show("the lobby", &lobby);
    println!("   The log put one first. The other kept its guest and lost the room.");

    println!("3. A booking site delivers a reservation. It is sealed to the hotel's key.");
    let mut site = lobby.add_channel(&store, "site").await?;
    let reservation = Reservation {
        reference: "R-1001".into(),
        guest: "Grace Hopper".into(),
        email: "grace@example.com".into(),
        from: 3,
        to: 6,
    };
    let receipt = site.deliver(&reservation).await?;
    site.deliver(&reservation).await?; // sent twice: one booking
    println!(
        "   The store's receipt: position {}.",
        receipt.body.position
    );
    lobby.sync().await?;
    office.sync().await?;

    println!("4. The office restarts. Its files are all it needs.");
    drop(office);
    let mut office = FrontDesk::open(&office_dir)?.ok_or("the office's files are gone")?;
    office.write(&Change::CheckIn {
        id: "site:R-1001".into(),
    })?;
    office.sync().await?;
    lobby.sync().await?;

    println!("5. The lobby makes a snapshot. Every device is then lost; the root key restores.");
    lobby.snapshot().await?;
    let kept = root.export();
    drop(lobby);
    drop(office);
    let root = haystash_client::RootKey::parse(&kept)?;
    let mut restored = FrontDesk::recover(&root, &new_dir, &store).await?;
    restored.sync().await?;
    show("the restored front desk", &restored);

    let before = FrontDesk::open(&lobby_dir)?.ok_or("the lobby's files are gone")?;
    if restored.hotel.bookings != before.hotel.bookings {
        return Err("the restored front desk does not see what the lobby saw".into());
    }
    restored.hotel.check()?;
    if restored.hotel.bookings.len() != 3 || restored.hotel.unassigned().count() != 1 {
        return Err("expected three bookings, one of them without a room".into());
    }
    println!("ok: every front desk saw the same hotel, and no room was held twice.");
    Ok(())
}
