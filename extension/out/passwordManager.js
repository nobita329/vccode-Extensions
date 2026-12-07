"use strict";

let vscodeApi;
function getVscode() {
    if (!vscodeApi) {
        vscodeApi = require("vscode");
    }
    return vscodeApi;
}

const HOST_INDEX_KEY = "remote-ssh.passwordHosts.v1";
const PASSWORD_KEY_PREFIX = "remote-ssh.password.v1:";
const MASKED_PASSWORD = "••••••••";

class SshPasswordManager {
    constructor() {
        this._secrets = null;
        this._logger = null;
        this._pendingManualLogins = new Map();
    }

    init(extensionContext, logger) {
        if (extensionContext && extensionContext.secrets) {
            this._secrets = extensionContext.secrets;
        }
        if (logger) {
            this._logger = logger;
        }
    }

    ensureSecrets(secretsOverride) {
        const secrets = secretsOverride || this._secrets;
        if (!secrets) {
            throw new Error("Encrypted SecretStorage is not initialized.");
        }
        return secrets;
    }

    normalizeHost(host) {
        let raw = String(host || "").trim();
        if (!raw) {
            return "";
        }
        if (/^ssh:\/\//i.test(raw)) {
            try {
                const u = new URL(raw);
                const hostPart = u.hostname;
                const userPart = u.username ? decodeURIComponent(u.username) : "";
                const portPart = u.port ? `:${u.port}` : "";
                raw = `${userPart ? userPart + "@" : ""}${hostPart}${portPart}`;
            } catch {
                raw = raw.replace(/^ssh:\/\//i, "").replace(/\/.*$/, "");
            }
        } else if (/^ssh\s+/i.test(raw)) {
            const tokens = raw.replace(/^ssh\s+/i, "").trim().split(/\s+/);
            let port = "";
            let target = "";
            for (let i = 0; i < tokens.length; i++) {
                const tok = tokens[i];
                if (tok === "-p" && i + 1 < tokens.length) {
                    port = tokens[++i];
                } else if (/^-p\d+$/.test(tok)) {
                    port = tok.slice(2);
                } else if (tok.startsWith("-")) {
                    if (["-i", "-l", "-F", "-J", "-o", "-b", "-c", "-D", "-L", "-R", "-W"].includes(tok) && i + 1 < tokens.length) {
                        i++;
                    }
                } else if (!target) {
                    target = tok;
                }
            }
            if (target) {
                raw = port && !target.includes(":") ? `${target}:${port}` : target;
            }
        }
        return raw.trim();
    }

    secretKeyForHost(host) {
        return PASSWORD_KEY_PREFIX + this.normalizeHost(host);
    }

    maskPassword(password) {
        if (!password) {
            return "";
        }
        return MASKED_PASSWORD;
    }

    isAutoLoginEnabled() {
        const vscode = getVscode();
        return vscode.workspace.getConfiguration("remote.SSH").get("autoLogin", true) !== false;
    }

    isPromptToSaveEnabled() {
        const vscode = getVscode();
        return vscode.workspace.getConfiguration("remote.SSH").get("promptToSavePassword", true) !== false;
    }

    parsePromptIdentity(promptUser) {
        const raw = String(promptUser || "").trim();
        if (!raw) {
            return { raw: "", pureUser: "", promptHost: "" };
        }
        const atIdx = raw.lastIndexOf("@");
        if (atIdx > 0) {
            let promptHost = raw.slice(atIdx + 1).trim();
            if (promptHost.startsWith("[") && promptHost.includes("]")) {
                promptHost = promptHost.replace(/^\[([^\]]+)\](?::\d+)?$/, "$1");
            } else {
                promptHost = promptHost.replace(/:\d+$/, "");
            }
            return {
                raw,
                pureUser: raw.slice(0, atIdx).trim(),
                promptHost
            };
        }
        return { raw, pureUser: raw, promptHost: "" };
    }

    extractPasswordPrompt(text, detail) {
        const raw = String(text || "").replace(/(?:(?:\x1b\[|\x9B)[=?>!]?[\d;:]*["$#'* ]?[a-zA-Z@^`{}|~])|(:?\x1b\].*?\x07)/g, "");
        if (!raw) {
            return undefined;
        }
        if (/passphrase|verification code|passcode|are you sure you want to continue/i.test(raw)) {
            return undefined;
        }
        const aposMatch = raw.match(/([^\s'"]+@[^\s'"]+|[a-zA-Z0-9\-_@\.\:\[\]]+)'s\s+password\s*:/i);
        if (aposMatch) {
            return { user: aposMatch[1], message: detail };
        }
        const forMatch = raw.match(/(?:^|\n|\s)(?:Enter\s+)?(?:your\s+)?password\s+for\s+([^\s:]+)\s*:/i);
        if (forMatch) {
            return { user: forMatch[1], message: detail };
        }
        const parenMatch = raw.match(/\(([^\s)]+@[^\s)]+)\)\s*password\s*:/i);
        if (parenMatch) {
            return { user: parenMatch[1], message: detail };
        }
        const userSpacePwMatch = raw.match(/(?:^|\n)\s*([^\s:]+@[^\s:]+)\s+password\s*:/i);
        if (userSpacePwMatch) {
            return { user: userSpacePwMatch[1], message: detail };
        }
        if (/(?:^|\n|\s)(?:enter\s+(?:your\s+)?)?password\s*:\s*$/i.test(raw) || raw.includes("Password:")) {
            return { user: "", message: detail };
        }
        return undefined;
    }

    async listHosts(secretsOverride) {
        const secrets = this.ensureSecrets(secretsOverride);
        const raw = await secrets.get(HOST_INDEX_KEY);
        if (!raw) {
            return [];
        }
        try {
            const parsed = JSON.parse(raw);
            if (!Array.isArray(parsed)) {
                return [];
            }
            return parsed
                .filter((entry) => entry && typeof entry.host === "string" && entry.host.trim().length > 0)
                .map((entry) => ({
                    host: entry.host.trim(),
                    updatedAt: typeof entry.updatedAt === "number" ? entry.updatedAt : 0
                }))
                .sort((a, b) => a.host.localeCompare(b.host));
        } catch (err) {
            this._logger?.error(`Failed to parse stored SSH host index: ${err.message}`);
            return [];
        }
    }

    async saveHostIndex(entries, secretsOverride) {
        const secrets = this.ensureSecrets(secretsOverride);
        const deduped = new Map();
        for (const entry of entries) {
            if (entry && typeof entry.host === "string") {
                const host = this.normalizeHost(entry.host);
                if (host) {
                    deduped.set(host, {
                        host,
                        updatedAt: typeof entry.updatedAt === "number" ? entry.updatedAt : Date.now()
                    });
                }
            }
        }
        const sorted = Array.from(deduped.values()).sort((a, b) => a.host.localeCompare(b.host));
        await secrets.store(HOST_INDEX_KEY, JSON.stringify(sorted));
        return sorted;
    }

    async getPassword(host, secretsOverride) {
        const secrets = this.ensureSecrets(secretsOverride);
        const normalized = this.normalizeHost(host);
        if (!normalized) {
            return undefined;
        }
        return secrets.get(this.secretKeyForHost(normalized));
    }

    async setPassword(host, password, secretsOverride) {
        const secrets = this.ensureSecrets(secretsOverride);
        const normalized = this.normalizeHost(host);
        if (!normalized) {
            throw new Error("SSH host cannot be empty.");
        }
        if (typeof password !== "string" || password.length === 0) {
            throw new Error("Password cannot be empty.");
        }
        await secrets.store(this.secretKeyForHost(normalized), password);
        const hosts = await this.listHosts(secrets);
        const nextHosts = hosts.filter((h) => h.host !== normalized);
        nextHosts.push({ host: normalized, updatedAt: Date.now() });
        await this.saveHostIndex(nextHosts, secrets);
        this._logger?.info(`Saved encrypted SSH password for "${normalized}" (${MASKED_PASSWORD})`);
    }

    async deletePassword(host, secretsOverride) {
        const secrets = this.ensureSecrets(secretsOverride);
        const normalized = this.normalizeHost(host);
        if (!normalized) {
            return false;
        }
        await secrets.delete(this.secretKeyForHost(normalized));
        const hosts = await this.listHosts(secrets);
        const nextHosts = hosts.filter((h) => h.host !== normalized);
        await this.saveHostIndex(nextHosts, secrets);
        this._logger?.info(`Deleted stored SSH password for "${normalized}"`);
        return true;
    }

    buildCandidateHostKeys(hostInfo, promptUser) {
        const candidates = [];
        const add = (val) => {
            if (typeof val === "string") {
                const trimmed = val.trim();
                if (trimmed && !candidates.includes(trimmed)) {
                    candidates.push(trimmed);
                }
                if (trimmed.endsWith(":22")) {
                    const noDefaultPort = trimmed.slice(0, -3);
                    if (noDefaultPort && !candidates.includes(noDefaultPort)) {
                        candidates.push(noDefaultPort);
                    }
                }
            }
        };

        const { raw: rawPrompt, pureUser, promptHost } = this.parsePromptIdentity(promptUser);

        if (hostInfo) {
            const hostName = hostInfo.hostName;
            const resolvedHostName = hostInfo.config && hostInfo.config.HostName;
            const isDifferentPromptHost = Boolean(
                promptHost &&
                hostName &&
                promptHost.toLowerCase() !== hostName.toLowerCase() &&
                (!resolvedHostName || promptHost.toLowerCase() !== resolvedHostName.toLowerCase())
            );
            if (isDifferentPromptHost) {
                if (rawPrompt) add(rawPrompt);
                if (pureUser) add(`${pureUser}@${promptHost}`);
                add(promptHost);
            }
            if (typeof hostInfo.toString === "function") {
                add(hostInfo.toString());
            }
            const user = hostInfo.user || (hostInfo.config && hostInfo.config.User) || pureUser;
            const port = hostInfo.port || (hostInfo.config && hostInfo.config.Port);

            if (user && hostName && port) {
                add(`${user}@${hostName}:${port}`);
            }
            if (user && hostName) {
                add(`${user}@${hostName}`);
            }
            if (hostName && port) {
                add(`${hostName}:${port}`);
            }
            if (pureUser && hostName) {
                add(`${pureUser}@${hostName}`);
            }
            if (rawPrompt) {
                add(rawPrompt);
            }
            if (hostName) {
                add(hostName);
            }

            if (resolvedHostName) {
                if (user && port) {
                    add(`${user}@${resolvedHostName}:${port}`);
                }
                if (user) {
                    add(`${user}@${resolvedHostName}`);
                }
                if (port) {
                    add(`${resolvedHostName}:${port}`);
                }
                if (pureUser) {
                    add(`${pureUser}@${resolvedHostName}`);
                }
                add(resolvedHostName);
            }

            if (promptHost) {
                if (pureUser && port) {
                    add(`${pureUser}@${promptHost}:${port}`);
                }
                if (pureUser) {
                    add(`${pureUser}@${promptHost}`);
                }
                if (port) {
                    add(`${promptHost}:${port}`);
                }
                add(promptHost);
            }

            if (!port) {
                if (user && hostName) add(`${user}@${hostName}:22`);
                if (hostName) add(`${hostName}:22`);
                if (user && resolvedHostName) add(`${user}@${resolvedHostName}:22`);
                if (resolvedHostName) add(`${resolvedHostName}:22`);
            }
        } else {
            if (rawPrompt) add(rawPrompt);
            if (promptHost && pureUser) add(`${pureUser}@${promptHost}`);
            if (promptHost) add(promptHost);
        }

        return candidates;
    }

    async findPasswordForConnection(hostInfo, promptUser, secretsOverride) {
        const secrets = secretsOverride || this._secrets;
        if (!secrets) {
            this._logger?.debug("Automatic login skipped: SecretStorage not initialized");
            return undefined;
        }

        const candidates = this.buildCandidateHostKeys(hostInfo, promptUser);
        this._logger?.debug(`Automatic login checking candidates: ${JSON.stringify(candidates)}`);

        for (const candidate of candidates) {
            const password = await this.getPassword(candidate, secrets);
            if (typeof password === "string" && password.length > 0) {
                return { hostKey: candidate, password };
            }
        }

        const lowerCandidates = new Set(candidates.map((c) => c.toLowerCase()));
        const savedHosts = await this.listHosts(secrets);
        for (const entry of savedHosts) {
            if (lowerCandidates.has(entry.host.toLowerCase())) {
                const password = await this.getPassword(entry.host, secrets);
                if (typeof password === "string" && password.length > 0) {
                    return { hostKey: entry.host, password };
                }
            }
        }

        // Unambiguous fallback: if user didn't pass username in hostInfo/prompt and exactly one saved entry matches *@hostName
        const { pureUser } = this.parsePromptIdentity(promptUser);
        const hostName = hostInfo && hostInfo.hostName ? hostInfo.hostName.toLowerCase() : "";
        const resolvedHostName = hostInfo && hostInfo.config && hostInfo.config.HostName ? hostInfo.config.HostName.toLowerCase() : "";
        if (!pureUser && !(hostInfo && hostInfo.user) && (hostName || resolvedHostName)) {
            const suffixMatches = savedHosts.filter((entry) => {
                const lower = entry.host.toLowerCase().replace(/:22$/, "");
                return (hostName && lower.endsWith("@" + hostName)) || (resolvedHostName && lower.endsWith("@" + resolvedHostName));
            });
            if (suffixMatches.length === 1) {
                const password = await this.getPassword(suffixMatches[0].host, secrets);
                if (typeof password === "string" && password.length > 0) {
                    return { hostKey: suffixMatches[0].host, password };
                }
            }
        }

        this._logger?.debug(`Automatic login found no stored password (saved hosts count: ${savedHosts.length})`);
        return undefined;
    }

    preferredHostKey(hostInfo, promptUser) {
        const { raw: rawPrompt, pureUser } = this.parsePromptIdentity(promptUser);
        if (hostInfo) {
            if (hostInfo.user && hostInfo.hostName) {
                return hostInfo.port
                    ? `${hostInfo.user}@${hostInfo.hostName}:${hostInfo.port}`
                    : `${hostInfo.user}@${hostInfo.hostName}`;
            }
            if (pureUser && hostInfo.hostName) {
                return hostInfo.port
                    ? `${pureUser}@${hostInfo.hostName}:${hostInfo.port}`
                    : `${pureUser}@${hostInfo.hostName}`;
            }
            if (hostInfo.hostName) {
                return hostInfo.port ? `${hostInfo.hostName}:${hostInfo.port}` : hostInfo.hostName;
            }
        }
        return rawPrompt || "";
    }

    createAutoLoginPasswordProvider(hostInfo, manualPasswordProvider, logger, secretsOverride) {
        const attemptedKeys = new Set();
        let lastMatchedHostKey = null;
        const log = logger || this._logger;

        return async (promptUser, message, token) => {
            const { raw: rawPrompt } = this.parsePromptIdentity(promptUser);
            const attemptScope = (rawPrompt || this.connectionKey(hostInfo) || "__default__").toLowerCase();

            if (!attemptedKeys.has(attemptScope) && this.isAutoLoginEnabled()) {
                attemptedKeys.add(attemptScope);
                try {
                    const match = await this.findPasswordForConnection(hostInfo, promptUser, secretsOverride);
                    if (match) {
                        lastMatchedHostKey = match.hostKey;
                        log?.info(`Automatic login: supplying encrypted password for "${match.hostKey}" (${MASKED_PASSWORD})`);
                        return match.password;
                    }
                } catch (err) {
                    log?.error(`Automatic login lookup failed: ${err.message}`);
                }
            } else if (lastMatchedHostKey) {
                log?.warn(`Stored password for "${lastMatchedHostKey}" was rejected; falling back to manual prompt.`);
                message = message
                    ? `${message} (Stored password for "${lastMatchedHostKey}" failed)`
                    : `Stored password for "${lastMatchedHostKey}" failed. Enter password.`;
            }

            if (typeof manualPasswordProvider !== "function") {
                return undefined;
            }

            const manualPassword = await manualPasswordProvider(promptUser, message, token);
            if (typeof manualPassword === "string" && manualPassword.length > 0) {
                const targetKey = lastMatchedHostKey || this.preferredHostKey(hostInfo, promptUser);
                if (targetKey) {
                    this._pendingManualLogins.set(this.connectionKey(hostInfo), {
                        hostKey: targetKey,
                        password: manualPassword,
                        isUpdate: Boolean(lastMatchedHostKey)
                    });
                }
            }
            return manualPassword;
        };
    }

    createTerminalAutoLoginInteractor(hostInfo, logger, secretsOverride) {
        const attemptedKeys = new Set();
        const log = logger || this._logger;
        const self = this;

        return {
            get id() {
                return "password";
            },
            async onData(data, _token, extra) {
                if (!self.isAutoLoginEnabled()) {
                    return { postAction: "keep" };
                }
                const parsed = self.extractPasswordPrompt(data, extra ? extra.detail : undefined);
                if (!parsed) {
                    return { postAction: "keep" };
                }
                const { raw: rawPrompt } = self.parsePromptIdentity(parsed.user);
                const attemptScope = (rawPrompt || self.connectionKey(hostInfo) || "__default__").toLowerCase();
                if (attemptedKeys.has(attemptScope)) {
                    return { postAction: "keep" };
                }
                attemptedKeys.add(attemptScope);
                const match = await self.findPasswordForConnection(hostInfo, parsed.user, secretsOverride);
                if (!match) {
                    return { postAction: "keep" };
                }
                log?.info(`Automatic login (terminal): supplying encrypted password for "${match.hostKey}" (${MASKED_PASSWORD})`);
                return {
                    postAction: "consume",
                    response: match.password,
                    isPassword: true
                };
            }
        };
    }

    connectionKey(hostInfo) {
        if (!hostInfo) {
            return "";
        }
        return typeof hostInfo.toString === "function" ? hostInfo.toString() : String(hostInfo.hostName || "");
    }

    clearPendingManualLogin(hostInfo) {
        this._pendingManualLogins.delete(this.connectionKey(hostInfo));
    }

    async maybePromptToSavePassword(hostInfo, secretsOverride) {
        const key = this.connectionKey(hostInfo);
        const pending = this._pendingManualLogins.get(key);
        if (!pending) {
            return;
        }
        this._pendingManualLogins.delete(key);

        if (!this.isPromptToSaveEnabled()) {
            return;
        }
        const secrets = secretsOverride || this._secrets;
        if (!secrets) {
            return;
        }

        const vscode = getVscode();
        const actionLabel = pending.isUpdate ? "Update Password" : "Save Password";
        const promptText = pending.isUpdate
            ? `SSH connection succeeded. Update the saved encrypted password for "${pending.hostKey}"?`
            : `SSH connection succeeded. Save password for "${pending.hostKey}" in encrypted SecretStorage for automatic login?`;

        const choice = await vscode.window.showInformationMessage(promptText, actionLabel, "Not Now");
        if (choice === actionLabel) {
            await this.setPassword(pending.hostKey, pending.password, secrets);
            vscode.window.showInformationMessage(`Encrypted password ${pending.isUpdate ? "updated" : "saved"} for "${pending.hostKey}".`);
        }
    }

    async promptMaskedPassword(title, prompt, placeholder) {
        const vscode = getVscode();
        return new Promise((resolve) => {
            const inputBox = vscode.window.createInputBox();
            inputBox.title = title;
            inputBox.prompt = prompt;
            inputBox.placeholder = placeholder || "Enter SSH password (masked)";
            inputBox.password = true;
            inputBox.ignoreFocusOut = true;

            let accepted = false;
            inputBox.onDidChangeValue((val) => {
                if (val.length > 0 && inputBox.validationMessage) {
                    inputBox.validationMessage = undefined;
                }
            });
            inputBox.onDidAccept(() => {
                const value = inputBox.value;
                if (!value) {
                    inputBox.validationMessage = "Password cannot be empty.";
                    return;
                }
                accepted = true;
                inputBox.dispose();
                resolve(value);
            });
            inputBox.onDidHide(() => {
                if (!accepted) {
                    inputBox.dispose();
                    resolve(undefined);
                }
            });
            inputBox.show();
        });
    }

    async pickHostForSet(getConfiguredHostsFn) {
        const vscode = getVscode();
        const savedHosts = await this.listHosts();
        const savedSet = new Set(savedHosts.map((h) => h.host));
        let configuredHosts = [];
        if (typeof getConfiguredHostsFn === "function") {
            try {
                configuredHosts = await getConfiguredHostsFn();
            } catch (err) {
                this._logger?.debug(`Could not read configured SSH hosts: ${err.message}`);
            }
        }

        const allHosts = Array.from(new Set([...savedHosts.map((h) => h.host), ...configuredHosts])).sort((a, b) =>
            a.localeCompare(b)
        );

        return new Promise((resolve) => {
            const qp = vscode.window.createQuickPick();
            qp.title = "Remote-SSH: Set SSH Password";
            qp.placeholder = "Select an SSH host or type user@host (or ssh user@host)";
            qp.ignoreFocusOut = true;
            qp.matchOnDescription = true;

            const baseItems = allHosts.map((host) => ({
                label: host,
                description: savedSet.has(host) ? `$(lock) Password saved (${MASKED_PASSWORD})` : "No password saved",
                host,
                isCustom: false
            }));

            const customItem = {
                label: "",
                description: "Custom SSH host",
                alwaysShow: true,
                host: "",
                isCustom: true
            };

            const refreshItems = (typedValue) => {
                const trimmed = this.normalizeHost(typedValue || "");
                if (trimmed && !allHosts.includes(trimmed)) {
                    customItem.label = `$(plus) Use "${trimmed}"`;
                    customItem.host = trimmed;
                    qp.items = [customItem, ...baseItems];
                } else {
                    qp.items = baseItems;
                }
            };

            refreshItems("");
            qp.onDidChangeValue((val) => refreshItems(val));

            let resolved = false;
            qp.onDidAccept(() => {
                const selected = qp.selectedItems[0];
                const chosenHost = selected ? selected.host : this.normalizeHost(qp.value);
                resolved = true;
                qp.dispose();
                resolve(chosenHost || undefined);
            });
            qp.onDidHide(() => {
                if (!resolved) {
                    qp.dispose();
                    resolve(undefined);
                }
            });
            qp.show();
        });
    }

    async pickSavedHost(title, placeholder) {
        const vscode = getVscode();
        const savedHosts = await this.listHosts();
        if (savedHosts.length === 0) {
            const action = await vscode.window.showInformationMessage(
                "No saved SSH passwords found in encrypted SecretStorage.",
                "Set Password..."
            );
            if (action === "Set Password...") {
                await vscode.commands.executeCommand("opensshremotes.setPassword");
            }
            return undefined;
        }

        const items = savedHosts.map((entry) => ({
            label: `$(server) ${entry.host}`,
            description: `$(lock) ${MASKED_PASSWORD}`,
            detail: entry.updatedAt ? `Updated ${new Date(entry.updatedAt).toLocaleString()}` : "Stored in encrypted SecretStorage",
            host: entry.host
        }));

        const picked = await vscode.window.showQuickPick(items, {
            title,
            placeHolder: placeholder,
            ignoreFocusOut: true,
            matchOnDescription: true
        });

        return picked ? picked.host : undefined;
    }

    async setPasswordInteractive(getConfiguredHostsFn, preselectedHost) {
        const host = preselectedHost ? this.normalizeHost(preselectedHost) : await this.pickHostForSet(getConfiguredHostsFn);
        if (!host) {
            return;
        }
        const existing = await this.getPassword(host);
        const title = existing ? `Update Password for ${host}` : `Set Password for ${host}`;
        const prompt = existing
            ? `Enter a new password for "${host}" (replaces ${MASKED_PASSWORD})`
            : `Enter password for "${host}" (stored encrypted in VS Code SecretStorage)`;

        const password = await this.promptMaskedPassword(title, prompt);
        if (!password) {
            return;
        }

        await this.setPassword(host, password);
        getVscode().window.showInformationMessage(`Encrypted password saved for "${host}" (${MASKED_PASSWORD}).`);
    }

    async editPasswordInteractive(preselectedHost) {
        const host = preselectedHost || (await this.pickSavedHost("Remote-SSH: Edit SSH Password", "Select an SSH host to edit its saved password"));
        if (!host) {
            return;
        }

        const password = await this.promptMaskedPassword(
            `Edit Password for ${host}`,
            `Enter new password for "${host}" (stored encrypted in VS Code SecretStorage)`
        );
        if (!password) {
            return;
        }

        await this.setPassword(host, password);
        getVscode().window.showInformationMessage(`Encrypted password updated for "${host}" (${MASKED_PASSWORD}).`);
    }

    async deletePasswordInteractive(preselectedHost) {
        const vscode = getVscode();
        const host = preselectedHost || (await this.pickSavedHost("Remote-SSH: Delete SSH Password", "Select an SSH host to delete its saved password"));
        if (!host) {
            return false;
        }

        const confirm = await vscode.window.showWarningMessage(
            `Are you sure you want to delete the saved password for "${host}"?`,
            {
                modal: true,
                detail: "This removes the encrypted password from VS Code SecretStorage. Automatic login will no longer use a saved password for this host."
            },
            "Delete"
        );

        if (confirm !== "Delete") {
            return false;
        }

        await this.deletePassword(host);
        vscode.window.showInformationMessage(`Saved password deleted for "${host}".`);
        return true;
    }

    async copyPasswordInteractive(preselectedHost) {
        const vscode = getVscode();
        const host = preselectedHost || (await this.pickSavedHost("Remote-SSH: Copy SSH Password", "Select an SSH host to copy its saved password"));
        if (!host) {
            return false;
        }

        const password = await this.getPassword(host);
        if (!password) {
            vscode.window.showWarningMessage(`No saved password found for "${host}".`);
            return false;
        }

        await vscode.env.clipboard.writeText(password);
        vscode.window.showInformationMessage(`Password for "${host}" copied to clipboard (${MASKED_PASSWORD}).`);
        return true;
    }

    async managePasswordsInteractive(getConfiguredHostsFn) {
        const vscode = getVscode();
        const savedHosts = await this.listHosts();

        const editBtn = { iconPath: new vscode.ThemeIcon("edit"), tooltip: "Edit Password" };
        const copyBtn = { iconPath: new vscode.ThemeIcon("copy"), tooltip: "Copy Password" };
        const deleteBtn = { iconPath: new vscode.ThemeIcon("trash"), tooltip: "Delete Password" };

        const addItem = {
            label: "$(add) Set Password for SSH Host...",
            description: "Add or update password for an SSH host",
            action: "add"
        };

        const hostItems = savedHosts.map((entry) => ({
            label: `$(server) ${entry.host}`,
            description: `$(lock) ${MASKED_PASSWORD}`,
            detail: entry.updatedAt ? `Updated ${new Date(entry.updatedAt).toLocaleString()}` : "Stored in encrypted SecretStorage",
            host: entry.host,
            buttons: [copyBtn, editBtn, deleteBtn]
        }));

        const qp = vscode.window.createQuickPick();
        qp.title = `Remote-SSH: Manage SSH Passwords (${savedHosts.length} host${savedHosts.length === 1 ? "" : "s"})`;
        qp.placeholder = "Select a saved SSH host or add a new password";
        qp.ignoreFocusOut = true;
        qp.matchOnDescription = true;
        qp.items = [addItem, ...hostItems];

        return new Promise((resolve) => {
            let handled = false;

            qp.onDidTriggerItemButton(async (event) => {
                handled = true;
                qp.dispose();
                const host = event.item.host;
                if (event.button === copyBtn) {
                    await this.copyPasswordInteractive(host);
                } else if (event.button === editBtn) {
                    await this.editPasswordInteractive(host);
                } else if (event.button === deleteBtn) {
                    await this.deletePasswordInteractive(host);
                }
                resolve();
            });

            qp.onDidAccept(async () => {
                const selected = qp.selectedItems[0];
                handled = true;
                qp.dispose();
                if (!selected) {
                    resolve();
                    return;
                }
                if (selected.action === "add") {
                    await this.setPasswordInteractive(getConfiguredHostsFn);
                    resolve();
                    return;
                }
                const actionPick = await vscode.window.showQuickPick(
                    [
                        { label: "$(copy) Copy Password", description: `Copy masked password (${MASKED_PASSWORD}) to clipboard`, action: "copy" },
                        { label: "$(edit) Edit Password", description: "Update stored password", action: "edit" },
                        { label: "$(trash) Delete Password", description: "Remove stored password (with confirmation)", action: "delete" }
                    ],
                    {
                        title: `SSH Host: ${selected.host}`,
                        placeHolder: "Choose an action",
                        ignoreFocusOut: true
                    }
                );
                if (actionPick) {
                    if (actionPick.action === "copy") {
                        await this.copyPasswordInteractive(selected.host);
                    } else if (actionPick.action === "edit") {
                        await this.editPasswordInteractive(selected.host);
                    } else if (actionPick.action === "delete") {
                        await this.deletePasswordInteractive(selected.host);
                    }
                }
                resolve();
            });

            qp.onDidHide(() => {
                if (!handled) {
                    qp.dispose();
                    resolve();
                }
            });

            qp.show();
        });
    }
}

const passwordManager = new SshPasswordManager();

module.exports = {
    SshPasswordManager,
    passwordManager,
    HOST_INDEX_KEY,
    PASSWORD_KEY_PREFIX,
    MASKED_PASSWORD,
    _setVscodeForTest(mockVscode) {
        vscodeApi = mockVscode;
    }
};
