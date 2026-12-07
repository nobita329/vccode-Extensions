# Remote - SSH (Password Manager & Automatic Login)

![Remote - SSH Password Manager & Automatic Login Preview](./assets/preview.png)

Enhanced build of **Remote - SSH (`v0.128.0`)** with encrypted SSH password management, multi-host credential storage, and automatic SSH login.

---

## Added Features

| Feature | Status |
| --- | --- |
| Set Password | ✅ Added |
| Edit Password | ✅ Added |
| Delete Password | ✅ Added |
| Copy Password | ✅ Added |
| Multiple SSH Hosts | ✅ Added |
| Encrypted SecretStorage | ✅ Added |
| Password Masking | ✅ Added |
| Delete Confirmation | ✅ Added |
| Automatic Login | ✅ Added |

---

## Commands

Open the Command Palette (`Ctrl+Shift+P` / `Cmd+Shift+P`) or click the Remote Indicator in the status bar:

- `Remote-SSH: Manage SSH Passwords...` (`opensshremotes.managePasswords`)
- `Remote-SSH: Set SSH Password...` (`opensshremotes.setPassword`)
- `Remote-SSH: Edit SSH Password...` (`opensshremotes.editPassword`)
- `Remote-SSH: Delete SSH Password...` (`opensshremotes.deletePassword`)
- `Remote-SSH: Copy SSH Password...` (`opensshremotes.copyPassword`)

## Settings

- `remote.SSH.autoLogin` (default: `true`): Automatically log in to SSH hosts using passwords saved in encrypted VS Code `SecretStorage`.
- `remote.SSH.promptToSavePassword` (default: `true`): Offer to save or update the password in encrypted `SecretStorage` after a successful manual password login.

## Installation

1. Download `ms-vscode-remote.remote-ssh-0.128.0.vsix` from the [Releases](https://github.com/nobita329/vccode-Extensions/releases) page (or from the repository root).
2. In VS Code, open **Extensions** → `...` → **Install from VSIX...** (or run):
   ```bash
   code --install-extension ms-vscode-remote.remote-ssh-0.128.0.vsix --force
   ```
