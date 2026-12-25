# Inviting people

**Status:** proposed
**Date:** 2026-12-24
**Companions:** [Registration tokens for nodes](2026-12-24-node-registration-tokens-design.md),
whose tokens, checks and audit record this uses, and [Post-quantum keys and
signatures](2026-12-24-request-signing-design.md), which has the goal of all three.

An admin invites someone with one command and sends them one line. They run it, and their `cinc`
works. Their private key is made on their computer and never leaves it.

**MUST**, **MUST NOT** and **SHOULD** are requirements, and each MUST has a test.

## Problem

Adding Bob to a server today takes this:

1. An admin runs `cinc user create bob --email … --key-file bob.pem`, and makes up a password.
2. The admin now holds Bob's private key and his password, and has to get both to him. Mail or chat
   is what people use. The key works until someone replaces it, and stays in the mailbox.
3. The admin adds Bob to the organization with the superuser's key, or invites him, which Bob can
   only accept once his key works.
4. Bob installs `cinc`, saves the file with the right permissions, and types the server's URL, the
   organization, his name and the path to the key into `cinc config create`.
5. He is asked whether to trust a certificate fingerprint that he has nothing to compare with.

`cinc user create --public-key` avoids the key in the mail, but needs Bob to know how to make one,
and an exchange of files in the other direction. Nobody does that.

A second laptop, or a lost one, starts this again. So does the first admin of a server set up by
hand: `cinc-server-ng setup` writes `alice.pem` on the server, for Alice to copy with `scp`.

## Goals

- **A private key never travels**, in any of these cases.
- One command for the admin, one for the person. Nothing to look up or to compare by eye.
- **The admin need not know whether the person has an account.** The command is the same, and so is
  the line. Only for an account that belongs to other organizations a server admin has to allow it
  first (section 2).
- What is sent is worth little: it works once, for a week, for one name, and can be revoked.
- **If someone else gets it first, both find out, and undoing it leaves nothing behind.**
- **Nobody gets into an account that exists**, and nobody can take a name ahead of the person that
  it belongs to.
- **A false line does no harm** to the person who runs it.
- **One invitation covers all the organizations that the person needs.** Adding more later takes
  more rights.
- No mail server, no identity provider and no web console needed. Better with them.

## What it looks like

Alice:

```
$ cinc org invite create bob
Send this to bob. It works once, until 31 December at 14:00:

  You're invited to the Cinc server chef.example.com, as bob.
  Install cinc: https://github.com/cinc-project/cinc-cli#install
  Then run:

  cinc join 'https://chef.example.com:8443/join#cincjoin1_k3v9…'
```

Bob:

```
$ cinc join 'https://chef.example.com:8443/join#cincjoin1_k3v9…'
alice invites you to myorg on chef.example.com, as bob.
Join? [Y/n] y
Your email address: bob@example.com
Made a private key: ~/.cinc/chef.example.com/bob.pem. It stays on this computer.
You're a member of myorg. Try: cinc node list
```

That is all. The certificate is trusted, the profile is written, and the invitation is accepted.

The other cases are the same line, made in another way:

| Case | Command |
|---|---|
| Bob is to join several organizations | `cinc org invite create bob --org web --org databases` |
| Bob needs another one later | A server admin allows it, and then he is invited there (section 2). |
| Bob has an account on this server already | Nothing changes for Alice, if it may join her organization. `cinc join` finds Bob's key on his computer, accepts with it, and adds a profile. |
| Bob gets a second computer | On the first: `cinc user key link`. On the second: the `cinc join` line it prints. |
| Bob lost his computer, or it was stolen | A server admin: `cinc user key link bob --replace`. It ends everything that the old one could do. |
| The first admin of a new server | `cinc-server-ng setup` shows a `cinc join` line, in place of writing `alice.pem` (section 4). |
| Bob has a console login, by LDAP for instance | `cinc join https://console.example.com` opens the browser (section 6). |

`cinc join` is one verb for everything a person can be given. It breaks the noun-verb rule of `cinc`
on purpose: it is the first command someone ever runs.

## Design

### 1. The link

```
https://chef.example.com:8443/join#cincjoin1_<id>_<secret>_<pin>_<next pin>
```

- `id` and `secret` are as in [a registration
  token](2026-12-24-node-registration-tokens-design.md#1-the-token): 80 and 256 random bits, of
  which the server keeps a hash. The prefix differs, and neither kind is accepted for the other.
- They are in the fragment, which browsers and proxies don't send and servers don't log. `cinc`
  sends the secret in an `Authorization` header.
- For a key link the path is `/users/bob`.
- **The pins answer "is this really the server?"** They are those of [the modern
  address](2026-12-24-request-signing-design.md#5-the-modern-endpoint), in base32, and Alice's
  `cinc` takes them from the connection that it has verified itself. Bob's `cinc` MUST find one of
  them to be the key of **the server's own certificate**, in the handshake of the very connection
  that it then uses. **A certificate that is merely sent along counts for nothing:** the real one is
  public, and anyone can attach it to theirs.
- For a server without a modern address there is one pin, of its certificate or of a CA which that
  verifies against by signature, name and date. Or none, if the certificate is from a public CA.
- `cinc join` without an argument asks for the line, for those who don't want it in their shell's
  history.

**What `cinc join` may do on Bob's computer.** Anyone can send Bob a line, for a server of their
own. So:

- **It asks first,** and shows the server, all the organizations, in which of them he will be an
  admin, and who invites. This comes from the server, after the pin and before anything is made:
  `GET` of the same path with the secret. Nothing is used up by it.
- **Trust goes to this one server,** in its profile. It MUST NOT be added to `trusted_certs`, where
  a certificate is good for every server.
- If there is a profile for that address with another pin, it stops. A line can't change whom Bob
  trusts.
- **Each server gets a key of its own,** and a folder of its own. Signatures before 2.0 don't say
  which server they are for, so with one key for two servers, the one could pose as Bob at the
  other.
- It never writes over a file. Names from the server MUST follow the server's own rules for names
  before they become part of a path, and control characters are taken out of whatever is shown.
- **It never makes the new profile the default** if there is one already, and says how to use it.
  Otherwise Bob's next `cinc cookbook upload` would go to whoever sent the line.
- **It asks for no password.** People type the one that they use everywhere. A password for the
  console is set in the console, or with `cinc user password`.

### 2. What an invitation holds

**An invitation is for one or more organizations:**

```
cinc org invite create bob --org web --org databases --admin-of web
```

Without `--org` it is the one of Alice's profile. Bob still gets one line, makes one key, and joins
all of them at once. `cinc` writes a profile for each.

It is a row in the global collection `invitations`: the hash, `username`, `email`, the organizations
and in which of them the person joins `admins`, whether to confirm (section 5), `expires_at`, the
creator with their key's name, and what became of it: when it was used, from which address, and the
fingerprint of the key. It is made at `POST /invitations`.

- The admin chooses the name, and joining can't change it. The email address is asked for when
  joining, unless the admin gave one with `--email`. It is not checked, so it MUST NOT be used to
  tell who someone is.
- It works once. It lasts 7 days by default and 30 at most, so that a new colleague can be invited
  before their first day.
- **Who may invite:** whoever may invite to the organization today, which takes update on it. By
  default those are its admins. **They need that right in every organization that the invitation
  names,** or nothing is made, and the answer says which one it was.
- **Nobody can hand out more than they have.** Only a member of an organization's `admins`, or the
  superuser, may invite someone into them.
- As for tokens: users only, never a client; and it is refused without HTTPS.
- **The creator's rights are checked again when it is used, for each organization.** One in which
  they have lost them is left out, and Bob and Alice are told. If none is left, it is a `401`.
- These routes are outside of `/organizations`, so no membership gate stands before them. They MUST
  be classified, and the handler MUST check each organization. Whoever may invite to one sees and
  can revoke its part of an invitation, and MUST NOT see the names of the others.
- An organization that is deleted is taken out of all invitations, so that a new one of that name
  does not inherit them.
- Inviting a name again replaces the open invitation *of the same creator*. So a line that got lost
  is no reason to look for the old one, and nobody can end the invitation of someone else this way.
- If two people invite the same new name to different organizations, the first line that is used
  makes the account. For the other one, the next section applies.

### Adding someone to more organizations later

**The invitation says which organizations an account is for. Adding another one takes more than an
organization's admin has: a server admin has to allow it.**

Names are shared by the whole server, and creating one takes a server admin today. If any
organization's admin could make accounts that are good everywhere, Mallory could invite `carol`
before Carol has one, use the line, and keep the key. Later another organization adds `carol`, and
Mallory is in it. The same goes for whoever intercepts a line.

It takes two rights, which may be held by two people:

1. A server admin allows it: `cinc user allow carol --org databases`.
2. Whoever may invite to `databases` invites her there, as always.

- **Neither is enough alone.** An organization's admin can't pull in an account from elsewhere, and
  a server admin can't put people into an organization that they have no rights in.
- Someone who has both, and the superuser, just runs `cinc org invite create carol --org databases`,
  which then asks for the code below.
- If the first is missing, the invitation is refused when it is made, and says what to ask for. It
  is checked again when it is used, because the account may be younger than the invitation.
- What is allowed is one organization, by its own id, and once. It ends if it is not used within 30
  days.
- **`allow` is not a yes or no.** The account may be Mallory's. It shows who made it, when, from
  which address, and its keys, and asks for a code that the person reads out, which `cinc user code`
  shows: 80 bits of a SHA-384 of the server's address, the account's id and all its keys.

**The rule holds on every way into an organization:** invitations, `POST …/association_requests`,
accepting one, and the superuser's `POST …/users`, which counts as both rights. What else such an
account can and can't do:

| An account that was made by an invitation | |
|---|---|
| In its organizations | Can do all that any member can. **Nobody there notices a difference** |
| As a server admin | Making it one is a server admin's act, and asks for the same code |
| Its name | Only the superuser can change it |
| In the console | Works with its own password. **A login by LDAP is refused** until a server admin has run `cinc user allow carol --ldap`, because LDAP would let in the person of that name, and not the one with the key. The console says how someone logged in with each request that it signs, and the server MUST refuse such an account if it does not |
| When it leaves its last organization, or that is deleted | It is deleted, with its keys. So taking out a thief leaves nothing, and Bob can be invited again under his name |

- **Accounts that a server admin or the superuser has made,** with `cinc user create` or `knife`,
  keep Chef's rule: an organization's admin may invite them, and they accept. Existing servers and
  tools go on as they are.
- An invitation that the superuser or a server admin makes creates an account like any other
  invitation. So there is one rule to know.
- `cinc org member list` shows who was invited by whom and when.

### 3. Joining

```http
POST /join
Authorization: Bearer cincjoin1_…

{"public_key": "-----BEGIN PUBLIC KEY-----\n…", "proof": {…}, "key_name": "bob-laptop", "email": "bob@example.com", "display_name": "Bob"}
```

The checks are those of [registering a
node](2026-12-24-node-registration-tokens-design.md#4-registering), in the same order and with the
same answers: shape, secret, standing, body, a repeat, nothing replaced, write. What differs:

- The body has `public_key`, its [`proof`](2026-12-24-signing-2.0-spec.md#proving-a-new-key) and
  `key_name`, and may have `email` and `display_name`. `email` is needed for a new user, unless the
  invitation has it. Anything else is `400`. As for nodes, the user is made from fields that are
  known by name, and the code is told who it acts for. The body can't name organizations: those are
  the invitation's.
- **If a user of that name exists, the invitation is not enough.** Otherwise it would be a way to
  take over an account. The answer is `409` with the code `account_exists`, and the invitation is
  not used up. `cinc` then sends `{"accept": "<id>"}` to the same path, *signed* with a key that it
  has for that name on this server, and without the secret in `Authorization`: a request has one
  kind of credential or the other. The signature covers the body, so it is for this invitation only.
  It MUST be that of the user who is invited, and not of a client of the same name, nor by way of
  the console. It only adds the memberships. One that he has already is left as it is, and `admins`
  is only added to, never taken away.
- If `cinc` has no such key, it says: "bob has an account already. Run `cinc user key link` on the
  computer where you use it, or ask a server admin."
- **An organization that this account may not join** (section 2) is left out like one in which Alice
  has lost her rights, and both are told that a server admin has to allow it. `403` if none is left.

- Alice is told, when Bob joins, that he had an account already, since when, and who made it. If
  that surprises her, it is not Bob.
- This is decided when the invitation is used, not when it is made. So it does not matter if Bob got
  his account in between, from another organization for instance.
- `409` too if the email address belongs to another user.
- If a *client* of that name holds the key it is refused too (`refuseSameNameKey`).
- One transaction writes the user, the key, all memberships and groups, and the use of the
  invitation, so nobody ends up in half of the organizations. It reaches across them, so it MUST be
  a `TxExclusive`, and take the `membership` locks in the order of the names, so that two of these
  can't wait for each other. It also needs the locks of accepting an invitation (`respondInvite`),
  the one for email addresses, and the removal of keys and passwords that an earlier user of that
  name left behind, as in `createActor`.
- The answer has the user's name, the organizations that they joined and those that were left out,
  and who invited them.

**A user without a password** is new for the users API's validation, which demands one. It means
that nobody can log in to the console as them, as for the superuser. They can set one later with
`cinc user password`. The alternative is what happens today: the admin makes one up, and mails it.
**The console also has to accept users whose only key is of the new kind.** Today the server refuses
its requests for anyone without a key that it can read.

**The key is post-quantum**, of the kind `mldsa87` or whatever the server asks for. `knife` can't
use such a key, so `cinc join --with-knife` makes an RSA key as well, under a name of its own. With
a server that has no new keys yet, `cinc` makes an RSA key of 3072 bits and says so.

### 4. Another computer, or a lost one

`cinc user key link` makes a link that adds a key to an account that exists. It is a row in the
global collection `key_links`, and is used at `POST /users/bob/join`.

- **Each computer has its own key,** named after it. The first one too: `default` is for RSA keys.
- Who may make one: Bob for himself, and whoever may add a key to his account today, which is a
  server admin or the superuser. A server admin cannot make one for a superuser. **All of this is
  checked again when it is used,** because Bob may have become a superuser since.
- It lasts 15 minutes if Bob makes it, and 24 hours if someone else does. It works once.
- **A link that someone else makes has to be confirmed** with the code of section 5. That is the
  default, because whoever has such a line first would be in an account that exists, and perhaps an
  admin's. With `--replace` nothing is deleted before that, except with `--now`.
- **It belongs to the account, not to the name.** The row has the account's own id, which is made
  with it and never used again. Otherwise a link that was left over would add a key to whoever is
  `bob` next. Links and invitations are deleted when an account is renamed or deleted, and a link
  when the key that made it goes.
- Bob sees it: `cinc user key list` has when each key was added and with what, `cinc` says so the
  next time he uses it from another computer, and the log has a line for each.

**When a computer was stolen, deleting its key is not enough.** Whoever has it could have added
other keys, set a password, changed the email address, or made links. `--replace` MUST therefore do
all of this in one transaction, when the link is used:

1. delete all other keys, the password, all links, and the invitations and tokens that the account
   has made;
2. end the console's sessions, by a counter in the account that they are compared with;
3. show the email address, and what the account's keys have changed in the last 90 days, as far as
   the log goes.

The other requests of the account are held off while this is written, and each write that adds a
key, link, token or invitation looks again whether the key that signed it is still there.

With `--now` the first two happen at once, and not only when the link is used. **That is what the
guide says for a theft.**

**The first admin.** `cinc-server-ng setup` shows a line that makes a server admin, so it is worth
more than any other:

- It lasts an hour, and `setup` waits. When it is used, `setup` asks for the code of section 5,
  which `cinc join` shows. It does not show the code itself.
- It is not shown if the output is not a terminal, because it would end up in a log. `--public-key`
  takes a key instead, for those who set up servers by machine.
- It is in the global collection, and is refused once there is another server admin.

### 5. When mail is not private enough: `--confirm`

A line that arrives by mail can be read by someone else, who then joins as Bob. Without `--confirm`
this comes out: Bob's attempt fails with "already used", with the time, and tells him to call Alice.
`cinc org invite list` shows her when it was used and from where, and removing the member undoes it.

With `--confirm`, whoever has the line gets nothing until Alice says yes:

```
$ cinc join 'https://…'                       $ cinc org invite confirm bob
Read this code to alice, by phone:            Someone used bob's invitation at 14:02 from 192.0.2.7.
  K7QM-2XRD-9TFA-5WPH                         Call bob, and type the code that they read to you:
Waiting for alice…                            > K7QM-2XRD-9TFA-5WPH
You're a member of myorg.                     bob is a member of myorg.
```

- Joining then stores only the public key, with the invitation, and answers `202`. No user exists
  until it is confirmed. Bob's `cinc` repeats the request until it gets `201`, or `401` if it was
  refused.
- **The code is 80 bits of a SHA-384** of the server's address and the pins *in the line that Bob
  has*, which the server keeps with the invitation, the invitation's `id`, the name, and the whole
  of Bob's new key. Someone who got in first has another code. So has someone who sent Bob a line
  for a server of their own, to have him read out a code for them.
  - It has 80 bits because it can be searched for ahead of time. With 40, a table of keys would do.
- **Alice types it, and is not shown it.** "Is this the code? [y/N]" gets a yes from everyone.
- `cinc` sends the `id` and the whole fingerprint of what Alice was asked about, and the server
  compares them again when it writes. So nobody can swap the key in between. Alice's rights are
  checked again as well.
- What waits is gone after an hour, and the line can be used again until it expires. So a stranger
  can hold Bob up, but not lock him out.
- It goes for people who have an account too.
- For several organizations one confirmation is enough, from the one who invited, or from someone
  who may invite to all of them.
- **It is the default with `--admin` and `--admin-of`**, and can be turned off with
  `--confirm=false`. An invitation that makes an admin is worth the phone call.

### 6. With a web console: the browser

People who can log in to the console have proved who they are. With LDAP they never have to be
invited to the console at all, and their computer should be able to join from there.

```
$ cinc join https://console.example.com
Opening your browser. Approve this computer there: bob-laptop
```

1. `cinc` makes a key pair, listens on a random port of `127.0.0.1`, and opens the console with the
   public key's fingerprint, the port and a random `state`. It shows a code: 80 bits of a SHA-384 of
   the console's address, `state`, and the whole public key.
2. The console asks Bob to log in, **also if he is logged in already**. Then it asks: "Add a
   computer to your account? **Type the code that you see in the terminal where you ran `cinc
   join`.**"
3. If the code is right, the console makes a key link for him that works for this fingerprint only
   and for 2 minutes, and sends the browser to `http://127.0.0.1:<port>/`.
4. `cinc` checks `state`, which works once, and the `Host` header, and uses the link as in section
   4.

**Why the code?** Mallory could send Bob the address that *her* `cinc` opened. He would log in at
the real console, and one click would add her key. That the result ends up at Bob's own computer is
no protection, because other users of it could listen on that port. With the code, Bob would have to
type something that he doesn't see anywhere. Codes that are *sent* to people, as TVs and some
command line tools have them, [are phished a
lot](https://www.okta.com/en-nl/blog/threat-intelligence/device-code-phishing--it-s-phishing-with-dynamite/).
So the page MUST say that a code from a message or a call is a fraud, and MUST NOT show the code
itself.

The page is a `POST` with a CSRF token, can't be framed (`frame-ancestors 'none'`), and has
`Referrer-Policy: no-referrer`. The port is a number from 1024 to 65535, and nothing else of the
address that it sends the browser to comes from the request.

On a machine without a browser, the console's "Add a computer" shows a `cinc join` line, the same as
`cinc user key link`.

The console SHOULD also have an invitation page, `https://console.example.com/join#…`, which shows
how to install `cinc` and the line to copy, and lets people who only want the console set a password
there. The page reads the fragment in the browser, loads nothing from other servers, and never sends
it to the console's own log. Such an account has no key at all, and is marked so: the server MUST
know the difference between "has no key, and needs none" and "has none that works", which it refuses
today.

### 7. Ways not taken

| Way | Why not |
|---|---|
| Mail the key, but encrypted, or in a zip | The password for it goes by mail as well. The admin still has the key. |
| Bob sends his public key | Safe, but a chore, and two exchanges. It stays possible: `cinc user create --public-key`. |
| No secret at all: Bob asks to join, and an admin approves | Anyone could fill the list with requests, and an admin gets used to clicking yes. `--confirm` has the good part of it, for people who were invited. |
| His SSH key, or the ones on GitHub | Most are Ed25519, which is no post-quantum key and is deprecated after 2030. |
| A password for a token | Something to guess, and a token that works for whoever holds it. |
| The server sends mail | One more thing to set up, and that breaks. Alice has a way to reach Bob. |

## Four questions

**Will ops be OK with it?** Nothing to run or to configure, and nothing to migrate. Everything that
works today still does, `knife` included. After restoring a backup, lines that were used since work
again, and keys that were deleted since are back. `cinc-server-ng storage after-restore` revokes the
lines and lists the keys. `storage copy` leaves them out, as it does tokens.

**Will it scale?** People, not fleets. Joining is a handful of writes, once for each person and
computer.

**Will it be hacked?**

| Someone has | They can | Limits |
|---|---|---|
| The line, before Bob | Join as Bob, as an ordinary member. Nothing if Bob has an account: that takes his key | A week, once. Bob's attempt fails and says so. Removing them from the organizations deletes the account. With `--confirm` they can only hold Bob up |
| The line, after Bob | Nothing | Used up, unless an older backup is restored |
| Bob's mailbox, a year later | Nothing | It never held a key |
| Bob's computer | Be Bob, and make that last | `--replace --now` ends all of it |
| A way to send Bob a line of their own | Have him join their server, if he says yes | It gets a key that is for this server only, no trust for others, no password, and is not his default |
| A copy of the database | No links, only hashes | As for tokens |
| A place between Bob and the server | Nothing | The server's own key has to be one of the pins |
| The rights of an admin of *another* organization | Make new accounts | They are good only in organizations where that admin may invite. For any other a server admin has to allow it |
| Alice's account | Invite others, but not get into an account that exists | Recorded under her name. Removing her ends her open invitations |

What stays a risk is a member's own power. By default a member may read everything in the
organization and change its cookbooks, which run as root on the nodes. So an invitation is worth
protecting even without `--admin`, and `--confirm` is one word.

**Is it easy to use?** Two commands, one for each side. Bob does not need to know what a key, a
certificate or a profile is.

## Building it

Each slice is one PR in one repository, with its tests first. It uses the tokens of the nodes'
document, so slice 1 there comes first.

1. **Server:** the account's own id; invitations for one or more organizations, and `/join`;
   `allow`, and the rule on every way into an organization; users without a password; the
   classification of the routes.
2. **`cinc-api` and `cinc-cli`:** `cinc join`, and `cinc org invite create` for everyone, with or
   without an account. **From here on nobody has to send a key.**
3. **`cinc-server-ng setup`** takes a public key, and shows a line once slice 5 is there. The
   install guide loses its `scp` step, and the check of the fingerprint by eye.
4. **Key links:** another computer, and `--replace` with everything that it ends.
5. **`--confirm`**. `--admin` and the line of `setup` are not there before it.
6. **Console:** its "New user" form makes an invitation in place of a key and a password; then the
   browser way.

### Tests that must exist

- **The whole way**, on Linux, macOS and Windows: invite, join on a clean computer, and `cinc node
  list` works, with a self-signed certificate and without a question about it.
- **No private key** in any request, response, log or store.
- **The pin:** a server with another certificate gets no secret: one for the right name from a
  trusted CA, and one with the real certificate attached.
- **A false line:** `cinc join` for a server that sends `../../x` as the name, control characters,
  or the address of a server that Bob knows with another pin. Nothing is written over, no other
  profile or trust changes, and the default stays.
- **Takeover:** an invitation for a name that has an account, without a signature, signed by another
  user, and signed by a client of that name; that email address; a client of that name with the same
  key. All refused, nothing changed, and the invitation still works for Bob.
- **With or without an account:** the same command and the same output. Bob gets his account between
  inviting and joining, and joins with his key.
- **More than they have:** a member, a server admin outside `admins`, a client, a validator and the
  console for someone else each try each kind of invitation.
- **Several organizations:** all or nothing if the inviter lacks one; an admin in one only is an
  admin in that one only; one is left out if the inviter lost their right, or it was deleted, or
  made again, since; a crash in between leaves no membership; two that overlap at once, on both
  backends. An admin of one does not see the names of the others.
- **More organizations later:** an organization's admin alone, a server admin alone, and an `allow`
  for another organization, one that was used, and one that has expired are refused, on each way in.
  Both together work.
- **Taking a name ahead of its owner:** each row of the table in section 2, and that the account is
  there until the last organization is left, and nothing of it after.
- **Names that change:** a link and an invitation for a user who was renamed, deleted, made again,
  or became a superuser.
- **The creator** is demoted, removed or deleted between inviting and joining.
- **Two at once** with one line: one joins, and the other is told. An invitation by someone else for
  the same name does not end the first.
- **`--confirm`:** no user, no membership and no working key before the yes; the code of another
  key, server or invitation is refused; a key that was swapped in between is too.
- **`--replace`:** a thief who has added a key, a password, a link, a token and an invitation, and
  changed the email address, has nothing left afterwards; a failure in between changes nothing.
- **The browser way:** a wrong `state` or code, another key than the approved one, a page in a
  frame, another `Host`, and a link that was sent to someone else all fail.
- **A user without a password** cannot log in to the console with an empty one, or any other.

## Later

- **Letting members add nodes.** Only admins may, because it takes create on the `clients`
  container. A role between the two would be useful, and `cinc org invite create bob
  --can-add-nodes` the place to give it.
- **Keys that expire by themselves**, once replacing one is a matter of `cinc join` or of nothing at
  all.
- **Keeping the key in the system's key store** in place of a file.
- **CI**, with the identity of the job: see "What comes next" in the nodes' document.
