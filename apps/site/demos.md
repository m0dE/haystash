<!-- Generated from apps/site/demos.html by scripts/agent-docs.mjs. Edit the HTML, then rerun it. -->

# Demos

> Two working apps built on Haystash: a local-first todo list with no backend or accounts, and Casefile, a SaaS app with sign-in, teams and an admin console. How to open each one and what to try.

Two working apps, one for each way to use Haystash. Both run against the same storage nodes, which you can [watch live](/network) while you use them.

*Local-first, no backend*

## Todo

A shared todo list in one file. There are no accounts and no server of its own: the list is a **vault**, opened by a code. The right-hand side shows exactly what a storage node holds.

### Sign in

Nothing to sign in to. Open it and start a list.

### Try this

- Add a few items and watch the encrypted copy appear on the right.
- Open the todo app in a second browser or a private window, enter the list’s code, and edit from both.
- Click **Go offline**, keep editing, then reconnect. Nothing is lost.

[Open Todo](/todo/)

*SaaS, with accounts and teams*

## Casefile

Case management for a small, fictional law firm, Moreno & Chen LLP. Users sign in with email and password, share cases with their team, and an admin console runs the platform. The platform still can’t read any case.

### Sign in

1. **Pick a demo account.** On the sign-in page, click a name under **Demo accounts** to fill it in, then sign in. Every demo account uses the password `casefile-demo-2026`.
2. **Unlock on this browser.** A browser the account hasn’t used before needs its keys. The demo account’s recovery code is filled in for you: click **Use recovery code**.

| Account | Email | Role |
| --- | --- | --- |
| Alice Moreno | `alice@moreno-chen.law` | Managing partner, owns the workspace |
| Bob Chen | `bob@moreno-chen.law` | Partner, workspace admin |
| Carol Diaz | `carol@moreno-chen.law` | Paralegal, member |
| Dave Patel | `dave@moreno-chen.law` | New associate, not in the workspace yet |

The **admin console** is the platform’s side. When you run the demo yourself it opens without a sign-in. On this site’s hosted demo it is private to the operator, because it can delete the shared accounts.

### Try this

- Sign in as Alice in one browser and Bob in another. Write a note and watch it appear for the other.
- Open a case and switch to **What the servers see**.
- As Alice, add Dave on the **Team** page, then sign in as Dave.
- On the **Security** page, approve a new device, grant support access to one case, and read the access log.
- On the sign-in page, **Can’t reach Casefile?** opens your files straight from the storage nodes, without Casefile.
- Running it yourself, open the admin console: suspend a user, review security events, and use **Breach simulation** to crash nodes, make one cheat, and search every disk for something a user typed.

[Open Casefile](/casefile/) [Admin console](/casefile/admin)

The hosted demo is shared by everyone who visits, so others may have changed the data. For your own copy, with the admin console, run `./scripts/dev.sh` from the repository: it starts the nodes, the apps and this site at `http://localhost:7300/`, and seeds the same accounts.
