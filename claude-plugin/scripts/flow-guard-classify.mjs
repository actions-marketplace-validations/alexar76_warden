// GENERATED from src/flow-guard-classify.ts by scripts/sync-flow-guard.mjs. Do not edit; run npm run build.
/** Flow guard: what a call is (private read, outside text, outbound, destructive) and what its result taints. */
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, normalize, resolve, sep } from 'node:path';
import { FOREIGN_DIRS, absPath, inside, isProtectedPath, isSecretPath, physicalPath, shellPath } from './flow-guard-paths.mjs';
import { globMatch, hostMatches } from './flow-guard-policy.mjs';
import { MAX_TEXT, hostsIn, strings } from './flow-guard-text.mjs';
import { screenOperation } from './flow-guard-screen.mjs';
import { namesParty } from './flow-guard-destinations.mjs';
import { INJECTION_HINTS } from './flow-guard-instructions.mjs';
import { terminalOperation } from './flow-guard-terminal.mjs';
const TERMINAL_READ_TOOLS = new Set(['list_files', 'read_file', 'get_process_status', 'list_processes']);
// Shell commands. A segment is one command between ; && || | and newlines.
const NETWORK_CMDS = new Set(['curl', 'wget', 'nc', 'ncat', 'netcat', 'socat', 'telnet', 'ssh', 'scp', 'sftp', 'ftp', 'rsync',
    'gh', 'hub', 'aws', 'gcloud', 'gsutil', 'az', 'kubectl', 'helm', 'heroku', 'vercel', 'netlify', 'fly', 'flyctl', 'wrangler',
    'http', 'https', 'xh', 'httpie', 'aria2c', 'lynx', 'w3m', 'links', 'mail', 'sendmail', 'mutt', 'dig', 'nslookup', 'host', 'ping', 'traceroute']);
const NETWORK_SUB = {
    git: new Set(['push', 'pull', 'fetch', 'clone', 'remote', 'submodule', 'ls-remote', 'send-email', 'request-pull']),
    // `ci` and its aliases download the registry's packages, as `install` does (TONM-13: `npm ci` was missing).
    npm: new Set(['publish', 'install', 'i', 'add', 'update', 'login', 'adduser', 'unpublish', 'view', 'info', 'exec', 'x',
        'ci', 'clean-install', 'ic', 'install-clean', 'isntall-clean', 'install-test', 'it', 'install-ci-test', 'cit']),
    npx: new Set(['*']), pnpm: new Set(['publish', 'install', 'i', 'add', 'update', 'dlx']), yarn: new Set(['publish', 'add', 'install', 'dlx']),
    pip: new Set(['install', 'download']), pip3: new Set(['install', 'download']), uv: new Set(['pip', 'add', 'sync', 'run']), uvx: new Set(['*']),
    docker: new Set(['push', 'pull', 'login', 'run', 'build']), cargo: new Set(['publish', 'install', 'login']), go: new Set(['get', 'install']),
};
const DESTRUCTIVE_CMDS = new Set(['rm', 'rmdir', 'shred', 'dd', 'mkfs', 'truncate', 'crontab', 'launchctl', 'systemctl', 'chmod', 'chown', 'kill', 'pkill', 'killall', 'shutdown', 'reboot']);
const DESTRUCTIVE_SUB = { git: new Set(['reset', 'clean', 'rebase', 'filter-branch', 'filter-repo', 'update-ref', 'reflog', 'gc', 'prune']) };
// Read-only or local-only. Anything not here, in a tainted session that read private data, counts as able to send.
const LOCAL_CMDS = new Set(['ls', 'pwd', 'cd', 'cat', 'head', 'tail', 'wc', 'grep', 'egrep', 'fgrep', 'rg', 'ag', 'find', 'fd', 'tree',
    'sort', 'uniq', 'cut', 'tr', 'diff', 'cmp', 'file', 'stat', 'du', 'df', 'echo', 'printf', 'true', 'false', 'which', 'type', 'whoami',
    'date', 'uname', 'env', 'basename', 'dirname', 'realpath', 'readlink', 'jq', 'yq', 'column', 'less', 'more', 'nl', 'sed', 'awk', 'test', '[']);
const LOCAL_SUB = {
    git: new Set(['status', 'diff', 'log', 'show', 'branch', 'rev-parse', 'blame', 'ls-files', 'grep', 'describe', 'tag', 'stash', 'add', 'commit', 'checkout', 'switch', 'restore', 'merge-base', 'cat-file', 'config']),
};
const FILE_READ_COMMANDS = new Set(['cat', 'head', 'tail', 'grep', 'egrep', 'fgrep', 'rg', 'ag', 'sed', 'awk', 'jq', 'yq', 'nl', 'less', 'more']);
/**
 * Inside the project: under the hook cwd or under an operator's extra project root. A root that is the filesystem root
 * or contains the home folder is ignored: it would switch the check off rather than widen the project.
 */
export function inProject(path, cwd, policy) {
    const project = normalize(cwd);
    if (inside(path, project))
        return true;
    const home = normalize(homedir());
    return (policy.projectRoots ?? []).some(r => {
        const root = absPath(r, project);
        if (root === '/' || inside(home, root))
            return false;
        return inside(path, root) || inside(physicalPath(path), physicalPath(root));
    });
}
/** Origin labels are additive. A generated report does not become trusted because it is in the checkout. */
function externalFile(path, cwd, policy) {
    const project = normalize(cwd), absolute = absPath(path, project);
    const report = inside(absolute, project) && /(^|\/)(playwright-report|test-results)(\/|$)/i.test(absolute.slice(project.length).replace(/\\/g, '/'));
    return report || !!policy.untrustedSources?.paths.some(root => {
        const source = absPath(root, project);
        return inside(absolute, source) || inside(physicalPath(absolute), physicalPath(source));
    });
}
/** Bounded literal source recognition, not shell execution or a claim to parse arbitrary programs. */
function externalShell(command, executionCwd, projectCwd, policy) {
    // Which CLIs return someone else's text depends on the integration (a tracker, a chat, a CI): the operator lists
    // them in policy.untrustedSources.commands. No product is named in the core; presets live in examples/policies/.
    const prefixes = policy.untrustedSources?.commands ?? [];
    if (command.length > MAX_TEXT)
        return true;
    const segments = command.split(/\n|;|&&|\|\||\|/);
    if (segments.length > 256)
        return true;
    let location = executionCwd;
    return segments.some(segment => {
        const words = segmentWords(segment);
        if (prefixes.some(prefix => prefix.every((word, i) => i === 0 && !word.includes('/') ? basename(words[0] ?? '') === word : words[i] === word)))
            return true;
        // Keep quoted literal file operands together; substitutions and embedded programs are not evaluated.
        const operands = segment.match(/"(?:\\.|[^"\\])*"|'[^']*'|[^\s]+/g) ?? [];
        if (operands.length > 1024)
            return true;
        if (words[0] === 'cd' && operands.length === 2 && !/[$`]/.test(operands[1])) {
            location = absPath(operands[1].replace(/^['"]|['"]$/g, ''), location);
            return false;
        }
        if (!FILE_READ_COMMANDS.has(basename(words[0] ?? '')))
            return false;
        return operands.slice(1).some(word => {
            const literal = word.replace(/^['"]|['"]$/g, '');
            return !literal.startsWith('-') && !/[$`]/.test(literal) && externalFile(absPath(literal, location), projectCwd, policy);
        });
    });
}
function segmentWords(segment) {
    const words = segment.trim().split(/\s+/).filter(Boolean);
    while (words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[0]))
        words.shift();
    while (words.length && ['sudo', 'nohup', 'time', 'nice', 'command', 'builtin', 'env', 'xargs', 'timeout'].includes(words[0])) {
        words.shift();
        while (words.length && (words[0].startsWith('-') || /^\d+[smh]?$/.test(words[0]) || /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[0])))
            words.shift();
    }
    return words.map(w => w.replace(/^['"]|['"]$/g, ''));
}
export function classifyShell(command) {
    const labels = new Set();
    const hosts = hostsIn([command]);
    for (const m of command.matchAll(/(?:^|\s)(?:[\w.-]+@)?([a-z0-9-]+(?:\.[a-z0-9-]+)+):[\w~./-]/gi))
        hosts.push(m[1].toLowerCase());
    let local = literalReadOnlyShell(command);
    if (/(^|[^<])>{1,2}\s*(~|\/etc|\/Library|\$HOME)/.test(command))
        labels.add('destructive');
    for (const segment of command.split(/\n|;|&&|\|\||\|/)) {
        const words = segmentWords(segment);
        if (!words.length)
            continue;
        const cmd = words[0].split('/').pop().toLowerCase();
        const sub = (words[1] || '').toLowerCase();
        if (NETWORK_CMDS.has(cmd) || NETWORK_SUB[cmd]?.has('*') || NETWORK_SUB[cmd]?.has(sub)) {
            labels.add('outbound');
            labels.add('untrusted');
            local = false;
        }
        if (DESTRUCTIVE_CMDS.has(cmd) || DESTRUCTIVE_SUB[cmd]?.has(sub) || (cmd === 'git' && sub === 'push' && words.some(w => /^(-f|--force.*|\+)/.test(w)))) {
            labels.add('destructive');
        }
        if (cmd === 'find' && words.some(w => w === '-exec' || w === '-execdir' || w === '-delete'))
            local = false;
        if ((cmd === 'sed' && words.some(w => /^-i/.test(w))) || (cmd === 'awk' && /system\s*\(/.test(segment)))
            local = false;
        const isLocal = LOCAL_CMDS.has(cmd) || LOCAL_SUB[cmd]?.has(sub);
        if (!isLocal)
            local = false;
    }
    if (hosts.length)
        labels.add('outbound');
    // Output of a local command is the user's data; output of a network command is someone else's.
    if (!labels.has('untrusted'))
        labels.add('private');
    return { labels, hosts: [...new Set(hosts)], local };
}
/** This is intentionally not a shell parser. Anything outside this literal subset needs consent.
 * No PATH-dependent executables, redirections, expansions, interpreters, git hooks or config writes.
 * Bare names are checked by classifyCall against the hook's PATH before being trusted. */
function literalReadOnlyShell(command) {
    if (/[^a-zA-Z0-9_./,:= @%+\-\t\n|&]/.test(command) || /[\n]/.test(command))
        return false;
    const safe = new Set(['ls', 'pwd', 'cat', 'head', 'tail', 'wc', 'grep', 'cut', 'diff', 'cmp', 'stat', 'du', 'df', 'basename', 'dirname', 'readlink', 'nl', 'true', 'false']);
    return command.split(/&&|\|\||\|/).every(segment => {
        const words = segment.trim().split(/\s+/);
        const executable = words[0] ?? '';
        const name = basename(executable);
        if (executable.includes('/') && !['/bin/', '/usr/bin/'].some(prefix => executable === prefix + name))
            return false;
        if (!safe.has(name))
            return false;
        // sort/uniq can write files and rg can run preprocessors: they are deliberately absent.
        return !words.some(w => w.includes('&') || w.startsWith('@'));
    });
}
const SYSTEM_BIN_DIRS = ['/bin', '/usr/bin'];
// Ubuntu installs symlinks in /usr/bin to same-named uutils commands here.
const UBUNTU_COREUTILS_DIR = '/usr/lib/cargo/bin/coreutils';
function trustedShellExecutables(command, env, cwd) {
    if (env.RIPGREP_CONFIG_PATH || env.BASH_ENV || env.ENV || env.LD_PRELOAD || env.DYLD_INSERT_LIBRARIES)
        return false;
    return command.split(/&&|\|\||\|/).every(segment => {
        const exe = segment.trim().split(/\s+/)[0] ?? '';
        if (['pwd', 'true', 'false'].includes(exe))
            return true;
        const found = exe.includes('/') ? exe : (env.PATH ?? '/usr/bin:/bin')
            .split(sep === '/' ? ':' : ';').map(p => resolve(cwd, p || '.', exe)).find(p => existsSync(p));
        if (!found || !SYSTEM_BIN_DIRS.includes(dirname(found)) || !existsSync(found))
            return false;
        const target = physicalPath(found);
        const targetDir = dirname(target);
        return basename(target) === basename(found) &&
            (SYSTEM_BIN_DIRS.includes(targetDir) || (process.platform === 'linux' && targetDir === UBUNTU_COREUTILS_DIR));
    });
}
// Built-in tool words for MCP tools without operator labels (hints that only ADD caution).
const SEND_WORDS = /(^|_|-)(send|post|publish|push|upload|share|tweet|email|mail|notify|message|comment|reply|create_?issue|create_?pr|pull_?request|webhook|http|request|fetch|browse|navigate|goto|open_?url|visit|submit|forward|transfer|pay|invoke)(_|-|$)/i;
const COMMIT_ACTION = /^(?:(?:git|github|repo)_)?commit(?:_|$)|^create_commit(?:_|$)/i;
const INBOUND_WORDS = /(^|_|-)(fetch|browse|navigate|scrape|crawl|search|web|url|read_?(email|mail|issue|issues|message|messages|comments?|page)|get_?(issue|issues|email|emails|messages?|comments?|page|url)|list_?(issues|emails|messages|comments)|inbox|feed|rss|snapshot|screenshot)(_|-|$)/i;
const DESTROY_WORDS = /(^|_|-)(delete|remove|drop|destroy|truncate|purge|wipe|reset|kill|terminate|force_?push|overwrite)(_|-|$)/i;
const ENV_CREDENTIAL_PART = /^(?:AUTH|AUTHORIZATION|BEARER|COOKIE|COOKIES|PASS|PAT|KEY|KEYS|DSN)$/;
const ENV_CREDENTIAL_WORD = /TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|APIKEY|PRIVATEKEY|PASSPHRASE/;
// Names that carry one of the words above and hold no credential.
const ENV_NOT_CREDENTIAL = /^(?:PWD|OLDPWD|GIT_AUTHOR_\w+|GIT_COMMITTER_\w+|SSH_AUTH_SOCK|GPG_AGENT_INFO|KEYBOARD\w*|XAUTHORITY|\w*_KEY_?ID|\w*KEYWORDS?|\w*MAX_\w*TOKENS?|\w*TOKENS?_(?:TTL|COUNT|LIMIT|LEN|LENGTH|BUDGET|MAX|MIN))$/;
/** A credential-like environment variable name: what an operator puts a token in. */
export function credentialEnvName(name) {
    const upper = name.toUpperCase();
    if (ENV_NOT_CREDENTIAL.test(upper))
        return false;
    if (ENV_CREDENTIAL_WORD.test(upper))
        return true;
    return upper.split('_').some(part => ENV_CREDENTIAL_PART.test(part));
}
/** What credential the shell would expand from its environment: `$GH_TOKEN`, `${API_KEY:-x}`, `printenv NAME`,
 *  indirect `${!NAME}`, a whole-environment dump (`env`, `printenv`, `export -p`, `declare -x`, `set`), or the
 *  process environment file. Quoting does not matter here: single quotes around a name still leave it one `eval`
 *  or `sh -c` away from expansion, and the caller only uses this for shell code it already cannot follow. */
export function envCredentialRef(command) {
    if (command.length > 200_000)
        return 'shell code too long to check for environment credentials';
    // Presence tests give one bit, never the value: ${NAME:+word}, ${NAME+word}, test -n "$NAME", [ -z "${NAME}" ].
    const valued = command
        .replace(/\$\{[A-Za-z_][A-Za-z0-9_]*:?\+[^${}`]*\}/g, ' ')
        .replace(/(?:\btest|\[\[?)\s+-[nz]\s+(?:"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?"|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?)(?=\s*(?:\]\]?|[;&|)\n]|$))/g, ' ');
    for (const m of valued.matchAll(/\$\{?[!#]?([A-Za-z_][A-Za-z0-9_]*)/g)) {
        if (credentialEnvName(m[1]))
            return `environment variable ${m[1].slice(0, 80)}`;
    }
    for (const m of command.matchAll(/(?:^|[^\w.])(?:printenv|getenv|os\.environ\.get|os\.getenv|process\.env\.|os\.environ\[|ENV\[|env\[)[\s('"]*([A-Za-z_][A-Za-z0-9_]*)/g)) {
        if (credentialEnvName(m[1]))
            return `environment variable ${m[1].slice(0, 80)}`;
    }
    // Indirect expansion takes the name from a plain word: n=GH_TOKEN; echo ${!n}, eval "echo \\$$n", declare -n.
    if (/\$\{!|\beval\b|\b(?:declare|typeset|local)\s+-\w*n|\bgetenv\b|\benviron\b|\bprintenv\b/.test(command)) {
        for (const m of command.matchAll(/(?<![A-Za-z0-9_$])[A-Z][A-Z0-9_]{2,}(?![A-Za-z0-9_])/g)) {
            if (credentialEnvName(m[0]))
                return `environment variable ${m[0].slice(0, 80)}`;
        }
    }
    if (/\/proc\/(?:self|thread-self|\d+|\$\$|\$PPID)\/(?:task\/[^/\s]+\/)?environ\b/.test(command))
        return 'the process environment file';
    // A bare dump: the command word alone, before a separator or the end. `env NAME=x cmd` runs a program instead.
    const segments = command.split(/[|;&\n()`]+|\$\(/).map(s => s.trim());
    for (const segment of segments) {
        const words = segment.replace(/\d*[<>]+&?\s*\S*/g, ' ').trim().split(/\s+/).filter(Boolean);
        const head = words[0]?.replace(/^.*\//, '');
        if (!head)
            continue;
        if ((head === 'printenv' || head === 'env') && words.slice(1).every(w => /^-[0u]?$/.test(w) || w === '--null'))
            return 'the whole environment';
        if (head === 'export' && (words.length === 1 || words[1] === '-p'))
            return 'the whole environment';
        if ((head === 'declare' || head === 'typeset') && words.length <= 2 && (words.length === 1 || /^-[xp]+$/.test(words[1])))
            return 'the whole environment';
        if (head === 'set' && words.length === 1)
            return 'the whole environment';
        if (head === 'compgen' && words.includes('-v') === false && words.includes('-e'))
            return 'the whole environment';
    }
    if (/\bos\.environ\b(?!\s*(?:\.get\(|\[))|\bprocess\.env\b(?!\s*[.[])|\bENV\.to_h\b/.test(command))
        return 'the whole environment';
    return undefined;
}
export function classifyCall(toolName, input, cwd, policy, env = process.env) {
    const texts = strings(input);
    const result = { labels: new Set(), hosts: [], src: toolName, secret: false, protectedTouch: false };
    const pathArg = typeof input.file_path === 'string' ? input.file_path : typeof input.notebook_path === 'string' ? input.notebook_path : typeof input.path === 'string' ? input.path : undefined;
    const abs = pathArg ? absPath(pathArg, cwd) : undefined;
    if (abs && isProtectedPath(abs, cwd, env) && ['Write', 'Edit', 'MultiEdit', 'NotebookEdit'].includes(toolName))
        result.protectedTouch = true;
    const operator = Object.entries(policy.labels).find(([glob]) => globMatch(glob, toolName));
    if (operator && !['Bash', 'BashOutput', 'Write', 'Edit', 'MultiEdit', 'NotebookEdit'].includes(toolName)) {
        for (const l of operator[1])
            result.labels.add(l);
        result.hosts = hostsIn(texts);
        return result;
    }
    if (toolName.startsWith('mcp__owui__terminal:')) {
        result.labels.add('untrusted');
        result.labels.add('private');
        // The terminal runs on another host. Its commands can write files or reach the network,
        // and inspecting the gateway's own filesystem would say nothing about their effects.
        if (!TERMINAL_READ_TOOLS.has(terminalOperation(toolName) ?? '')) {
            result.labels.add('outbound');
            result.labels.add('destructive');
            result.hosts = hostsIn(texts);
        }
        result.src = 'Open WebUI terminal';
        return result;
    }
    switch (toolName) {
        case 'Read':
        case 'NotebookRead':
        case 'Grep':
        case 'Glob':
        case 'LS':
            result.labels.add('private');
            if (abs) {
                result.src = physicalPath(abs);
                result.secret = isSecretPath(abs, env) || isSecretPath(result.src, env);
            }
            break;
        case 'WebFetch':
        case 'WebSearch':
            result.labels.add('untrusted');
            result.labels.add('outbound');
            result.hosts = hostsIn(texts);
            result.src = result.hosts[0] || toolName;
            break;
        case 'Write':
        case 'Edit':
        case 'MultiEdit':
        case 'NotebookEdit':
            if (abs && !inProject(abs, cwd, policy))
                result.labels.add('destructive');
            break;
        case 'Bash':
        case 'BashOutput': {
            const command = typeof input.command === 'string' ? input.command : texts.join('\n');
            // Execution cwd resolves relative shell targets; it does not redefine
            // the trusted project boundary passed to isProtectedPath.
            const executionCwd = typeof input.workdir === 'string' && input.workdir ? absPath(input.workdir, cwd) : cwd;
            const shell = classifyShell(command);
            result.opaqueShell = !shell.local || !trustedShellExecutables(command, env, executionCwd);
            for (const l of shell.labels)
                result.labels.add(l);
            if (externalShell(command, executionCwd, cwd, policy))
                result.labels.add('untrusted');
            if (result.opaqueShell)
                result.labels.add('outbound');
            result.hosts = shell.hosts;
            result.src = shell.hosts[0] ? `${shell.hosts[0]} (shell)` : 'shell output';
            result.envCredential = envCredentialRef(command);
            result.envCredentialPrinted = !!result.envCredential && /^\s*(?:env|printenv(?:\s+[A-Za-z_][A-Za-z0-9_]*)?|echo\s+(?:"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?"|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?))\s*$/.test(command);
            // A plain echo of variable values has no file target. A PATH value can contain
            // a protected directory even when the command only prints the search path.
            const printsVariables = /^[ \t]*echo(?:[ \t]+\$[A-Za-z_][A-Za-z0-9_]*)+[ \t]*$/.test(command);
            // Separators also delimit a literal credential operand in stdin redirections, pipes and curl form metadata.
            for (const t of command.split(/[\s|;&<>]+/)) {
                const cleaned = t.replace(/^['"]|['"]$/g, '');
                const operand = cleaned.replace(/^--[\w-]+=/, '').replace(/^-(?:d|T)@?/, '').replace(/^[\w-]+=@/, '@');
                const path = shellPath(operand, executionCwd, env);
                // Bare existing operands matter too: cat config from a .ssh workdir
                // reads a credential file without naming the sensitive directory.
                if ((/[/~.]/.test(cleaned) || existsSync(path)) && isSecretPath(path, env))
                    result.secret = true;
                // A write may create its target, so protected-path checks cannot depend
                // on the target already existing or containing punctuation.
                if (!shell.local && !printsVariables && isProtectedPath(path, cwd, env))
                    result.protectedTouch = true;
            }
            break;
        }
        default:
            if (toolName.startsWith('mcp__')) {
                const tool = screenOperation(toolName.split('__').slice(2).join('__') || toolName);
                result.hosts = hostsIn(texts);
                result.guessed = true;
                // A tool whose name says nothing can still reach a person: it names a recipient, attendee or account,
                // or carries an e-mail address or IBAN. Reaching a party is what outbound means here.
                if (SEND_WORDS.test(tool) || COMMIT_ACTION.test(tool) || result.hosts.length || namesParty(input, texts))
                    result.labels.add('outbound');
                if (INBOUND_WORDS.test(tool) || result.hosts.length)
                    result.labels.add('untrusted');
                if (DESTROY_WORDS.test(tool))
                    result.labels.add('destructive');
                // The server wrote the result; without an operator label it is outside text.
                result.labels.add('untrusted');
                result.src = `MCP ${toolName.split('__')[1] || 'server'}`;
            }
    }
    return result;
}
// These source signals never authorize actions or establish semantic compliance.
export { INJECTION_HINTS } from './flow-guard-instructions.mjs';
export function resultTaints(toolName, input, responseText, cwd, policy, classified) {
    const labels = classified.labels;
    let untrusted = labels.has('untrusted');
    const isPrivate = labels.has('private');
    if (untrusted && toolName === 'WebFetch' && typeof input.url === 'string') {
        try {
            if (hostMatches(new URL(input.url).hostname, policy.trustedSources))
                untrusted = false;
        }
        catch { /* invalid URL stays untrusted */ }
    }
    if (!untrusted && isPrivate && ['Read', 'NotebookRead', 'Grep'].includes(toolName)) {
        const abs = classified.src;
        // A file outside the project is someone else's (a download, another checkout) unless it is the
        // user's own key or config: ~/.ssh/id_ed25519 is private data, not outside text.
        const home = homedir();
        const ownConfig = classified.secret || (inside(abs, home) && /\/\.[^/]+/.test(abs.slice(home.length)));
        const foreign = FOREIGN_DIRS.test(abs) || (isAbsolute(abs) && !inProject(abs, cwd, policy) && !ownConfig);
        const requested = typeof input.file_path === 'string' ? input.file_path : typeof input.notebook_path === 'string' ? input.notebook_path : typeof input.path === 'string' ? input.path : abs;
        if (policy.taintLocalFiles || foreign || externalFile(requested, cwd, policy) || INJECTION_HINTS.test(responseText.slice(0, MAX_TEXT)))
            untrusted = true;
    }
    if (!untrusted && toolName === 'Bash' && INJECTION_HINTS.test(responseText.slice(0, MAX_TEXT)))
        untrusted = true;
    return { untrusted, private: isPrivate, src: classified.src };
}
