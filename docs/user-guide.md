# Groupthink — User Guide

Groupthink lets you combine LDAP groups — and other saved expressions —
using set operations (union, intersect, minus) to define a group's
membership as a formula instead of a hand-maintained list. Once saved, an
administrator can have the result published back into the directory as a
real group with fully evaluated membership.

If you're setting up or administering the application itself, see the
[Administrator Guide](admin-guide.md) instead.

## Contents

- [Signing in](#signing-in)
- [The building canvas](#the-building-canvas)
- [Finding groups and expressions](#finding-groups-and-expressions)
- [Combining things](#combining-things)
- [Reading the result](#reading-the-result)
- [Saving an expression](#saving-an-expression)
- [Editing a saved expression](#editing-a-saved-expression)
- [Permissions: who can see and change what](#permissions-who-can-see-and-change-what)
- [Circular references and why they're refused](#circular-references-and-why-theyre-refused)
- [Publishing: from expression to a real group](#publishing-from-expression-to-a-real-group)
  - [If access changes after you save](#if-access-changes-after-you-save)
- [If you're an administrator: viewing as another user](#if-youre-an-administrator-viewing-as-another-user)

---

## Signing in

Groupthink signs you in through your organisation's Google or Microsoft
account (whichever your administrator has enabled) and matches that to your
entry in the directory. If neither is available, a development-only mock
sign-in may be offered instead.

Some organisations put Groupthink behind a web server that signs you in
itself, for example with your Windows or Kerberos login. Then you're signed
in automatically, with no Groupthink sign-in page. In that setup, **Sign out**
signs you out of Groupthink only: the web server still knows who you are, and
continuing signs you straight back in. To sign out completely, sign out of
that server or close your browser. Always open Groupthink at the address your
organisation gave you: reaching it any other way skips the web server, and
you'll find yourself signed out.

Your directory identity (your **uid**) appears at the top right once signed
in. Hover or tap it to see the DN you're signed in as and the groups you
belong to — useful for checking why you can or can't see something.

If sign-in succeeds but you land on an error saying no matching directory
entry was found, or that your sign-in matched more than one entry, that's
something your administrator needs to fix on their end — see them, not this
guide. The same goes, with web-server sign-in, for an error saying your
sign-in is "not in the form this application is configured to accept", or
that your request "did not come through that server".

A sign-in lasts 12 hours from when you signed in, however much you use it.
Then you're asked to sign in again, or, with web-server sign-in, signed back
in automatically. **Sign out** ends that sign-in
completely, not just in the current tab: anyone holding a copy of it is
signed out too. Signing out in one browser doesn't affect a separate
sign-in in another browser or device.

## The building canvas

The main screen has three connected parts:

1. **Add a leaf** — search for groups and saved expressions to bring onto
   the canvas.
2. **Expression** — the canvas itself, where you select items and combine
   them with union / intersect / minus.
3. **Description**, **Diagram**, **LDAP filter**, and **Resolved members** —
   different views of whatever is currently on the canvas.

Everything updates live as you build: the filter, the description, the
diagram, and the resolved member list all reflect exactly what's on the
canvas right now.

## Finding groups and expressions

Type into the search box (or press **/** anywhere on the page to jump to
it). Results include both raw LDAP groups (from source branches you have
read access to) and saved expressions (that you have read access to) —
use the **All / Groups / Expressions** tabs to narrow it down.

For a large directory, search-as-you-type is often faster than browsing,
but browsing is there too: results are organized as an expandable tree
matching the directory's OU structure and the saved-expression folder
structure.

### Path search

You can type a path directly instead of (or as well as) a name, using `/`
to separate levels, written **most-significant name first** — the same
order Active Directory's `canonicalName` uses:

```
example.com/groups/eng/platform
```

The leading `attr=` on each RDN can be dropped; the search matches by name.
This is usually the fastest way to jump straight to something you already
know the location of, rather than typing a fragment of its name and picking
from matches.

Click a result to add it to the canvas as a leaf. Groups show their DN and
current member count; saved expressions you have write access to show an
**edit** button and, if you also have write access at that point in the
tree, an **access** button (see [Permissions](#permissions-who-can-see-and-change-what)).

## Combining things

Select two or more items on the canvas (click to select/deselect), then
choose an operation:

- **Union** (∪) — everyone in any of the selected sets.
- **Intersect** (∩) — only those in every selected set.
- **Minus** (∖) — the first selected item, with everyone in the rest
  removed. Order matters here — select the set you're subtracting *from*
  first.

The combined result becomes a single new node on the canvas, which you can
then combine further with other leaves or with other combined nodes — this
is how you build up an arbitrarily nested expression. **Clear canvas**
starts over.

## Reading the result

- **Description** toggles between a **set theory** rendering (using ∪ ∩ ∖
  and short labels for nested expressions) and a **filter phrasing** in
  plain language.
- **Diagram** draws the same expression as nested boxes reflecting its
  actual structure — operations and nesting, not proportional overlap. The
  depth slider (1–10) controls how far into nested sub-expressions the
  diagram expands before collapsing a box to just its label; turn it down
  for a very deep expression if the diagram gets hard to read, or up to see
  further into what a referenced expression actually contains.
- **LDAP filter** shows the compiled filter string this expression
  evaluates to, with a **Copy filter** button.
- **Resolved members** lists everyone the expression currently evaluates
  to, with a running count — this reflects the directory's *current* state,
  live, not what was true whenever it was last saved or published.
  It only works for source groups you have read access to, the same rule
  saving uses. If the canvas holds a group you can't read, the member list
  stays empty and the **LDAP filter** box shows the reason instead.

## Saving an expression

Give it a name and choose where it lives in the published-set tree, using
the same path-typing or browsing interface as the search box — type a path
or browse, and a folder that doesn't exist yet is created for you as part
of saving. **Save** is disabled until both a name and a location are set.

Where you save something matters beyond organisation: permissions and,
eventually, where it gets published into LDAP are both determined by
*where in the tree* an expression lives (see
[Permissions](#permissions-who-can-see-and-change-what) and
[Publishing](#publishing-from-expression-to-a-real-group)).

If the save is refused — most often because it would create a
[circular reference](#circular-references-and-why-theyre-refused), because
you don't have write access at the chosen location, or because it uses a
source group you don't have read access to — the reason is shown next to the
Save button in plain language.

Saving also records you as the person who last saved this expression's
formula. That matters for publishing: see
[If access changes after you save](#if-access-changes-after-you-save).

## Editing a saved expression

Click **edit** next to a saved expression (wherever you have write access
to it) to load it back onto the canvas. While editing, an **editing** badge
appears above the canvas naming what you're editing.

To stop without saving, click the **editing** badge itself. If you've
changed anything, a confirmation bar appears — **Discard changes** abandons
your edits and clears the canvas; **Keep editing** dismisses the bar and
leaves things as they are.

## Permissions: who can see and change what

Access is granted per person or per group, at a point in the tree, and
**inherits downward** — a grant on a folder applies to everything under it.
There are no deny rules; the strongest applicable grant always wins, and
write access always includes read access.

If you have write access at some point in the published-set tree, an
**access** button appears there (on the canvas search results and in the
save-location browser). It opens a panel showing:

- what's granted **directly at this node**,
- what's **inherited** from a folder above it, and
- a form to add a new grant (by person or by group DN) — read or write.

You always have full access to anything you own or to anything inside a
folder you have write access to. If you can't see an **access** button
somewhere, you don't currently have write access there — ask whoever owns
that part of the tree, or an administrator.

Read access to a *source* group (as opposed to a saved expression) is
granted separately, per source branch. It determines which raw LDAP groups
even show up as searchable leaves for you, and which ones you can preview
or save in an expression.

## Circular references and why they're refused

An expression can reference other saved expressions — that's what makes
nested composition possible — but a **circular** reference (expression A
depends on B which depends back on A) is refused, both when building on the
canvas and, as a backstop, when saving.

This isn't an arbitrary restriction: a genuinely circular definition has no
well-defined, finite membership to evaluate — there's no group of DNs that
consistently satisfies both definitions at once. If you try to combine
something that would create a cycle, the interface prevents it or explains
why at save time, naming what would need to change.

Editing an existing expression is checked the same way, including against
every other expression that currently references it — so an edit that would
only become circular because of something *pointing at* the one you're
editing is still caught.

## Publishing: from expression to a real group

Saving an expression only stores it inside Groupthink. For its evaluated
membership to become a real LDAP group somewhere, the folder it lives in
(or one above it) needs to have been given an **output location** by an
administrator — see the [Administrator Guide](admin-guide.md) if that's you.

Once that's set up, publishing happens either on a schedule (interval set
per output location) or when an administrator runs it by hand. You don't
need to do anything further after saving; if you change an expression,
whatever's published there updates on the next run.

The **Resolved members** panel on the canvas always shows the *current*
live evaluation regardless of publishing status — it's the fastest way to
check what an expression would produce before it's ever written anywhere.

### If access changes after you save

An expression only keeps publishing while **the person who last saved its
formula** can still read every source group it uses directly. For
expressions saved before this was recorded, the owner is checked instead.

If that person loses read access to one of those groups, because a grant
was removed or they've left the organisation, the expression stops
publishing, and so does anything that references it. In fact the whole
output location it publishes to stops being updated until it's fixed:
nothing there is changed or removed, but nothing is written either. An
administrator sees an error naming the expression and the person in that
location's run history, and when they preview or run publishing.

To get it publishing again, someone who can read all of its source groups
opens it with **edit** and saves it. Renaming it isn't enough: only saving
the formula records a new person.

## If you're an administrator: viewing as another user

If you're a member of the admin group, a **View as…** control appears in
the header. Opening it (hover, click, or tab to it — it works the same way
as the uid display) lets you pick any directory user and see the
application exactly as they would, including their exact permissions —
useful for confirming a grant actually did what you intended, or for
diagnosing why someone can't see something.

While viewing as another user, a banner names who you're impersonating with
a **Return to yourself** button. Deciding whether you're *allowed* to
impersonate is always based on your real identity, never the person you're
currently viewing as — so impersonating an ordinary user correctly costs
you your admin rights for the duration, matching what they'd actually see.

Viewing as someone is for looking only: you can browse, search, preview and
open the access panel, but saving, deleting, granting access and the admin
page's changes are turned off until you **Return to yourself**. Otherwise
your changes would be recorded as theirs.
