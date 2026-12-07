# Back office access: create your passkey

*Template to send with the enrollment link. Replace the parts in brackets.*

To enter the back office of [site name], you will not need a password to remember: you will use a **passkey**,
unlocked by the fingerprint, face or PIN of your phone or computer.

## Your link

You receive a personal link, separately from this message. It works once and stays valid for 72 hours. Do not forward
it: whoever opens it first creates the passkey.

## Before you start

- **Open the link on the device and in the browser you will use afterwards.** A passkey stays where it is created: one
  created in Chrome is kept by Google and may not be offered in Firefox; one created on an iPhone is kept by iCloud
  Keychain. For another device, ask for a new link.
- Allow about ten minutes, and an authenticator app if you want the backup method (Google Authenticator, Microsoft
  Authenticator, 2FAS, Aegis…).

## Steps

1. Open the link, name this device if you wish, then tap "Create my passkey".
2. Your device shows its own screens: confirm with your fingerprint, face or PIN.
   - On a computer with Chrome, **Google Password Manager** may ask for your phone's screen lock the first time. That
     is expected: the code stays with Google and your device; we never see it.
   - On Windows, the **Windows Hello** window may offer "this device" or "a phone": choose the device that will keep
     the passkey.
   - If the page says this device already has a passkey for this account, confirm with it: the rest is the same.
3. **Backup method (recommended)**, in case you lose this device: scan the QR code with your authenticator app, choose
   a password of 12 characters at least, then type the six-digit code the app shows. You have 30 minutes, and a typo
   can be corrected without starting over. You can also skip this step and do it later: as long as you have none,
   the sign-in page offers "Set up a backup method" after each sign-in, and asks for your passkey once more.
   - If your browser offers to save this password, it files it under "[user name] (gate)". If it offers instead to
     update the password of the back office itself (WordPress, for example), decline: they are two different
     passwords.
4. "All set.": you are done.

## Afterwards

- To enter: [back office address], then "Sign in with a passkey".
- If your device answers that no passkey is available (it happens with Firefox on Android): open "My passkey is not
  offered", type your user name ([user name]) and confirm. That browser remembers it for the next times.
- Without your device: "Other method: password and code", with your user name ([user name]), your password and the
  current code. The field then shows "[user name] (gate)": that is expected, it is the name your browser files this
  password under.
- A session lasts 12 hours at most; "Sign out" ends it.

## Good to know

- We will never ask for your PIN, your password or a code from the app, by e-mail or by phone.
- Lost or new device, or a question: [contact]. We remove that device's passkey and, if needed, send you a new link.
