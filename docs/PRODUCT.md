# Product principles

What linkcheck is for, and how to choose when two good things conflict. The full design is in [SPEC.md](../SPEC.md).

**In one line:** an AI agent asks where a link really goes, and gets a verdict with evidence, before anyone opens it.

**Who uses it:** agents call it. People read the result through their agent, or try one link on the landing page.

## Principles

1. **A wrong SAFE is the worst result.** A wrong SUSPICIOUS costs a moment of attention. A wrong SAFE can cost an account. When a check can't finish, the verdict must get stricter. Where the code falls short of that, it is a bug.
2. **Show the evidence.** Every verdict says why. The agent has to be able to explain it to a person.
3. **Never overstate.** SAFE means "no threat signals found", not "proven safe". A skill scan's best result is `NO_FLAGS`, because a pattern scan can't prove safety.
4. **Look without touching.** Read response headers only. Never load or run the page being checked. The one exception is a skill scan, which reads the skill's own files from GitHub.
5. **Don't keep what people check.** linkcheck does not store checked links.
6. **Free and easy to connect.** The public server needs no account or key. VirusTotal and TypeSafe need the owner's keys, so they are owner-only extras. The public result works without them.
7. **Stay small.** One Worker, three tools, one maintainer. A new signal needs a real miss behind it, not a good idea.

## Not building

- Opening or rendering the page being checked.
- A browser extension or a phone app.
- Reading QR codes. The calling model can do that and then pass the link here.
- Accounts, billing or per-user history on the public server.

## When principles conflict

The lower number wins. For example, a faster answer that skips a check loses to principle 1.
