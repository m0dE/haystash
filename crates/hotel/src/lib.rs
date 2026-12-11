//! # haystash-hotel: a small hotel on one sealed log
//!
//! An example of an app on `haystash-client`, and the thing the stress test runs.
//!
//! - A [`FrontDesk`] is one of the hotel's devices. It writes [`Change`]s.
//! - A [`Channel`] is a booking site. It delivers [`Reservation`]s, sealed to the hotel's key:
//!   it cannot read the log, and neither can the store.
//! - [`Hotel`] is the state. It is nothing but the log's items applied in the log's order by
//!   [`Hotel::apply`], so every front desk ends with the same hotel.
//!
//! The one rule that needs care is what happens when two front desks, both offline, give the
//! same room to two guests. The log puts one booking first. The other keeps its guest and
//! dates and loses the room: it is listed as unassigned for a person to sort out. No booking
//! is dropped and no room is ever held twice. The rule is in `apply` and nowhere else.

use haystash_client::{Device, FileVault, Item, Joining, Kind, RootKey, Sender, SigningKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub use haystash_client::{Error, JoinRequest, Receipt, H32};

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stay {
    Reserved,
    InHouse,
    Out,
    Cancelled,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Booking {
    pub guest: String,
    pub email: String,
    /// `None`: the room it asked for was taken by a booking earlier in the log.
    pub room: Option<u32>,
    /// Nights `from..to`, as day numbers.
    pub from: u32,
    pub to: u32,
    pub stay: Stay,
    /// A front desk's key id, or a channel's label.
    pub source: String,
    pub paid_cents: i64,
    pub notes: Vec<String>,
}

/// What a front desk writes.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "do", rename_all = "snake_case")]
pub enum Change {
    /// The first change of a hotel: how many rooms it has.
    Open {
        rooms: u32,
    },
    Book {
        id: String,
        guest: String,
        email: String,
        room: u32,
        from: u32,
        to: u32,
    },
    Move {
        id: String,
        room: u32,
    },
    CheckIn {
        id: String,
    },
    CheckOut {
        id: String,
    },
    Cancel {
        id: String,
    },
    Pay {
        id: String,
        cents: i64,
    },
    Note {
        id: String,
        text: String,
    },
}

/// What a channel delivers.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Reservation {
    /// The channel's own id for it. The same reference delivered twice is one booking.
    pub reference: String,
    pub guest: String,
    pub email: String,
    pub from: u32,
    pub to: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Hotel {
    pub rooms: u32,
    pub bookings: BTreeMap<String, Booking>,
    /// The position of the last item applied.
    pub at: u64,
}

impl Hotel {
    /// Is `room` free for nights `from..to`, not counting booking `except`?
    pub fn free(&self, room: u32, from: u32, to: u32, except: &str) -> bool {
        room < self.rooms
            && !self.bookings.iter().any(|(id, b)| {
                id != except
                    && b.room == Some(room)
                    && b.stay != Stay::Cancelled
                    && b.from < to
                    && from < b.to
            })
    }

    pub fn unassigned(&self) -> impl Iterator<Item = (&String, &Booking)> {
        let waiting = |b: &Booking| b.room.is_none() && b.stay == Stay::Reserved;
        self.bookings.iter().filter(move |(_, b)| waiting(b))
    }

    /// Apply one item of the log. Items come in the log's order; one handed over twice (after
    /// a restart) is skipped by its position.
    pub fn apply(&mut self, item: &Item) {
        if item.position <= self.at {
            return;
        }
        match &item.kind {
            Kind::Snapshot { bytes } => {
                if let Ok(hotel) = serde_json::from_slice(bytes) {
                    *self = hotel;
                }
            }
            Kind::Change { bytes, .. } => {
                if let Ok(change) = serde_json::from_slice(bytes) {
                    self.change(&item.author, change);
                }
            }
            Kind::Delivery { from, bytes } => {
                if let Ok(reservation) = serde_json::from_slice(bytes) {
                    self.reserve(from, reservation);
                }
            }
            Kind::Members | Kind::Unreadable => {}
        }
        self.at = item.position;
    }

    fn change(&mut self, author: &str, change: Change) {
        match change {
            Change::Open { rooms } => {
                if self.rooms == 0 {
                    self.rooms = rooms;
                }
            }
            Change::Book {
                id,
                guest,
                email,
                room,
                from,
                to,
            } => {
                if from >= to || self.bookings.contains_key(&id) {
                    return;
                }
                let room = Some(room).filter(|r| self.free(*r, from, to, &id));
                let source = author.to_string();
                let booking = Booking {
                    guest,
                    email,
                    room,
                    from,
                    to,
                    stay: Stay::Reserved,
                    source,
                    paid_cents: 0,
                    notes: Vec::new(),
                };
                self.bookings.insert(id, booking);
            }
            Change::Move { id, room } => {
                let Some(b) = self.bookings.get(&id) else {
                    return;
                };
                let movable = matches!(b.stay, Stay::Reserved | Stay::InHouse);
                if movable && self.free(room, b.from, b.to, &id) {
                    self.bookings.get_mut(&id).unwrap().room = Some(room);
                }
            }
            Change::CheckIn { id } => self.step(&id, Stay::Reserved, Stay::InHouse, true),
            Change::CheckOut { id } => self.step(&id, Stay::InHouse, Stay::Out, true),
            Change::Cancel { id } => self.step(&id, Stay::Reserved, Stay::Cancelled, false),
            Change::Pay { id, cents } => {
                if let Some(b) = self.bookings.get_mut(&id) {
                    b.paid_cents = b.paid_cents.saturating_add(cents);
                }
            }
            Change::Note { id, text } => {
                if let Some(b) = self.bookings.get_mut(&id).filter(|b| b.notes.len() < 20) {
                    b.notes.push(text);
                }
            }
        }
    }

    fn step(&mut self, id: &str, from: Stay, to: Stay, needs_room: bool) {
        if let Some(b) = self.bookings.get_mut(id) {
            if b.stay == from && (b.room.is_some() || !needs_room) {
                b.stay = to;
            }
        }
    }

    /// A channel's reservation gets the lowest free room, or none.
    fn reserve(&mut self, channel: &str, r: Reservation) {
        let id = format!("{channel}:{}", r.reference);
        if r.from >= r.to || self.bookings.contains_key(&id) {
            return;
        }
        let room = (0..self.rooms).find(|room| self.free(*room, r.from, r.to, &id));
        let booking = Booking {
            guest: r.guest,
            email: r.email,
            room,
            from: r.from,
            to: r.to,
            stay: Stay::Reserved,
            source: channel.to_string(),
            paid_cents: 0,
            notes: Vec::new(),
        };
        self.bookings.insert(id, booking);
    }

    /// What must always hold: no room is held by two bookings on the same night.
    pub fn check(&self) -> Result<(), String> {
        for (id, b) in &self.bookings {
            if let Some(room) = b.room.filter(|_| b.stay != Stay::Cancelled) {
                if !self.free(room, b.from, b.to, id) {
                    return Err(format!("room {room} is held twice (booking {id})"));
                }
            }
        }
        Ok(())
    }
}

/// One of the hotel's devices, with the hotel's state kept beside its keys.
pub struct FrontDesk {
    pub dev: Device,
    pub hotel: Hotel,
    dir: PathBuf,
}

impl FrontDesk {
    fn vault(dir: &Path) -> Box<FileVault> {
        Box::new(FileVault(dir.join("device.json")))
    }

    /// A new hotel at `store`. The root key is returned once.
    pub async fn create(
        dir: &Path,
        store: &str,
        rooms: u32,
    ) -> Result<(FrontDesk, RootKey), Error> {
        let (dev, root) = Device::create(store, Self::vault(dir), None).await?;
        let mut desk = FrontDesk {
            dev,
            hotel: Hotel::default(),
            dir: dir.to_path_buf(),
        };
        desk.write(&Change::Open { rooms })?;
        Ok((desk, root))
    }

    /// Admit a new front desk that keeps its files in `dir`. In a real app the request, the
    /// code and the welcome travel between two machines; here both ends are in one process.
    pub async fn admit(&mut self, dir: &Path, admin: bool) -> Result<FrontDesk, Error> {
        let (joining, request, code) = Joining::start();
        let welcome = self.dev.approve(&request, &code, admin).await?;
        let dev = joining.finish(&welcome, Self::vault(dir))?;
        Ok(FrontDesk {
            dev,
            hotel: Hotel::default(),
            dir: dir.to_path_buf(),
        })
    }

    /// A front desk the root key admits, after every device was lost.
    pub async fn recover(root: &RootKey, dir: &Path, store: &str) -> Result<FrontDesk, Error> {
        let dev = root.recover(store, Self::vault(dir)).await?;
        Ok(FrontDesk {
            dev,
            hotel: Hotel::default(),
            dir: dir.to_path_buf(),
        })
    }

    /// Open the front desk whose files are in `dir`, if there is one.
    pub fn open(dir: &Path) -> Result<Option<FrontDesk>, Error> {
        let Some(dev) = Device::open(Self::vault(dir))? else {
            return Ok(None);
        };
        let hotel = std::fs::read(dir.join("hotel.json"))
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        Ok(Some(FrontDesk {
            dev,
            hotel,
            dir: dir.to_path_buf(),
        }))
    }

    /// Queue a change. It is safe on disk when this returns, online or not.
    pub fn write(&mut self, change: &Change) -> Result<u64, Error> {
        self.dev
            .write(&serde_json::to_vec(change).expect("serializes"))
    }

    /// Read what is new, send what is queued, apply, save, acknowledge: the whole of what an
    /// app does to stay in step. Returns how many items were applied.
    pub async fn sync(&mut self) -> Result<usize, Error> {
        let items = self.dev.sync().await?;
        for item in &items {
            self.hotel.apply(item);
        }
        self.save()?;
        self.dev.ack()?;
        Ok(items.len())
    }

    /// The state goes to disk before the device forgets the items it came from.
    fn save(&self) -> Result<(), Error> {
        let temp = self.dir.join("hotel.json.tmp");
        let bytes = serde_json::to_vec(&self.hotel).expect("serializes");
        std::fs::write(&temp, bytes)
            .and_then(|_| std::fs::rename(&temp, self.dir.join("hotel.json")))
            .map_err(|e| Error::Vault(e.to_string()))
    }

    /// Make the hotel as it is now the log's starting point, and drop the entries before it.
    /// Call right after a [`sync`](Self::sync).
    pub async fn snapshot(&mut self) -> Result<(), Error> {
        let bytes = serde_json::to_vec(&self.hotel).expect("serializes");
        self.dev.snapshot(&bytes).await
    }

    /// Let a channel deliver. Returns the channel, which holds its own key.
    pub async fn add_channel(&mut self, store: &str, label: &str) -> Result<Channel, Error> {
        let key = SigningKey::generate();
        self.dev.add_sender(key.public(), label, 100_000).await?;
        Ok(Channel(Sender::new(store, self.dev.log(), key)))
    }
}

/// A booking site. All it can do is deliver.
pub struct Channel(pub Sender);

impl Channel {
    pub async fn deliver(&mut self, reservation: &Reservation) -> Result<Receipt, Error> {
        let bytes = serde_json::to_vec(reservation).expect("serializes");
        self.0.deliver(&bytes).await
    }
}
