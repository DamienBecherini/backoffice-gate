# Ideas

Leads noted along the way. Nothing here is decided, planned or started: each one needs a study before any work, and
may well be dropped.

## A profile for a WordPress that is public (a shop)

Today the gate protects a whole site: `'protect' => ['/*']`, and a public path is a file served as it is, never PHP
(see [architecture.md](architecture.md)). That fits a back office nobody else visits. It does not fit a WordPress
whose pages are public, such as a WooCommerce shop, where only the administration should be behind the gate.

What it would take:

- protect `/wp-admin/` and `/wp-login.php` only (real directory and real file, so protection by path holds for
  lock 1), while `/wp-admin/admin-ajax.php` and `/wp-admin/admin-post.php` stay open: shops and many plugins call them
  for visitors. That is a public PHP file, by script name, which no lock knows today (the same need as a payment
  webhook);
- locks 2 and 3 run inside PHP on every request: they would have to tell an administration request from a visitor's;
- customers sign in through the shop's own pages, not through `wp-login.php`: to check that nothing of theirs goes
  through the protected paths (password reset, for one).

What it would give, and not give: the sign-in to the administration behind a passkey. Not the flaws of plugins that
visitors can reach (front pages, `admin-ajax.php`, REST API): those stay as exposed as on any WordPress.

## One sign-in instead of two

After the gate, the application asks for its own user name and password. Lead: sign the person in to the application
as the gate lets them through (a gate user linked to a WordPress user).

- Gain: one sign-in; no second password, so nothing for a password manager to mix up with the gate's backup password.
- Cost: the gate becomes the only lock on that account. To weigh against the two locks of today.
