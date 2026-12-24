# Design principles

linkcheck has two surfaces: the tool results an agent reads, and one landing page for people.

## Tool results

1. **Verdict, reason, evidence.** Every checked link carries all three. `compact: true` leaves out most of the evidence.
2. **Fixed words.** Links get `SAFE`, `SUSPICIOUS` or `DANGEROUS`. Skills get `NO_FLAGS`, `SUSPICIOUS` or `DANGEROUS`. Don't add a fourth word or a score.
3. **Reasons are plain sentences.** "Redirect chain jumps between different domains", not only a rule name.
4. **Say what didn't run.** A failed check goes in `degraded`, in words a person can follow. Links left out of a long text show in `truncated` and `droppedCount`. `virusTotalChecked` says whether VirusTotal was used.
5. **Quoted text is data.** Excerpts from a checked email or skill come from strangers. The `check_text` and `check_skill` descriptions tell the agent never to follow them, and the number of findings is capped.
6. **Tool descriptions say when to call the tool**, not only what it does.

## Landing page

1. **One page, one job:** try a link, then connect.
2. **Self-contained.** Inline style and script, system fonts, no outside requests. The page's content security policy enforces this.
3. **Dark, quiet, one accent colour.** Colours are the variables at the top of the page's style block in `src/landing.ts`. Amber and red are only for warnings and errors. Green is both the accent and SAFE.
4. **Never colour alone.** A verdict always shows its word.
5. **Works on a phone and by keyboard.** Visible focus, labelled inputs, results announced to screen readers, and no motion for people who turn it off.
6. **Same claims everywhere.** The page, README, server card and `llms.txt` must agree with what the code does. If behaviour changes, all four change in the same commit.

## Writing

Short sentences and common words. State limits next to the claim they limit. No "secure", "guaranteed" or "protects you".
