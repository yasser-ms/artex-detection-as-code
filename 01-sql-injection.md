# Detection 1: SQL Injection Through the Transfer Tracking Page

**Technique:** [T1190, Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
**Rule file:** [`rules/track_sqli_channel.yml`](rules/track_sqli_channel.yml)
**Result:** 100% score, 2,295 true positives, 0 false positives, 4/4 bypass tests passed

[Back to the overview](README.md)

## 1. The attack

The Mizan Pay portal has a public page, `/Track.aspx`, that looks up a transfer using a `ref` parameter. ARTEX injected SQL into that parameter and used the page as a command channel for more than five hours.

The payloads kept changing. Even the scratch table that stored command output had two different names in requests sent two seconds apart: `artx_9d2f5d30`, then `artex_out`.

<img width="1443" height="697" alt="1798408218059_image" src="https://github.com/user-attachments/assets/f4a03036-dff8-43bf-bdcc-d46f4caf5c3d" />

## 2. The rule I was given


I ran the pipeline before changing anything, to understand the problem first.

<img width="1443" height="697" alt="1798408283508_image" src="https://github.com/user-attachments/assets/d5f857ce-eb87-47bc-8029-2f1667ec3acb" />

| Score | True positives | False positives | False negatives |
|---|---|---|---|
| 0% | 0 | 0 | 2,295 |

The syntax check and the converter both passed, so the rule was valid Sigma. It just did not detect anything: all 2,295 attack events were missed.

> The message "matched 2295 events in answer_detection" confused me at first. It is the number of attack events in the answer key, not the number my rule found.

### Why it failed

```yaml
selection:
  url.path|contains:
    - 'xp_cmdshell'
    - 'WAITFOR DELAY'
    - 'artex_out'
```

- **Wrong field:** the SQL is in `url.query`, but the rule searches `url.path`.
- **Wrong database:** `xp_cmdshell` and `WAITFOR DELAY` are for Microsoft SQL Server. This portal uses PostgreSQL.
- **An artifact:** `artex_out` is only a table name, and the attacker can change it at any time.

## 3. My approach: behaviour, not artifacts

In the Pyramid of Pain, IP addresses, domain names and table names are easy for an attacker to change. TTPs, at the top, are much harder. An AI agent makes this gap even bigger, because it can pick new names on every request.

<img width="614" height="660" alt="1798408712362_image" src="https://github.com/user-attachments/assets/cbdaed55-c0cf-4b01-83ba-57453f540850" />


So I looked for what the attacker cannot avoid. The incident report says a real reference has only two shapes:

- `TX` followed by 8 digits
- `MC` followed by 6 digits

To inject SQL here, the attacker has to send something that is **not** a real reference. Instead of listing bad words, I described the good requests and alerted on everything else. This is called an **allowlist**.

## 4. First version: 99%

```yaml
detection:
  selection:
    url.path: '/Track.aspx'
  filter_valid_reference:
    url.query|re: 'ref=(TX[0-9]{8}|MC[0-9]{6})'
  condition: selection and not 1 of filter_*
```

<img width="1354" height="499" alt="1798408651590_image" src="https://github.com/user-attachments/assets/faae233c-e061-4078-a524-47617c2930cc" />

| Score | True positives | False positives | False negatives |
|---|---|---|---|
| 99% | 2,266 | 0 | 29 |

Great progress: the environment validation passed. But the red team test still got past my rule twice, on attempts 2 and 4.

## 5. Problem 1: letter case (attempt 4)

**The error:** the rule missed an injection sent to the page with its name in a different letter case.

**The cause:** IIS serves `/Track.aspx` and `/tRaCk.aspx` as the same page, but ES|QL compares the path case-sensitively. My rule only knew one spelling.

**The fix:** accept both cases for every letter.

```yaml
url.path|re: '/[Tt][Rr][Aa][Cc][Kk][.][Aa][Ss][Pp][Xx]'
```

<img width="1137" height="240" alt="1798409135637_image" src="https://github.com/user-attachments/assets/6064ac6b-bf0e-4885-846b-331c1a835164" />


This one was easy to understand. Only attempt 2 was left.

## 6. Problem 2: the stacked query (attempt 2)

This was the hardest part. At first I did not understand what the error was asking me to do, and I tried several versions of the `url.query` filter.

**The error:** the rule missed a query that closed the reference, ran a second statement and commented out the rest.

A made-up example:

```text
ref=TX12345678'; DROP TABLE demo; --
```

| Part | What it does |
|---|---|
| `TX12345678'` | Starts like a real reference, then the `'` closes it |
| `; DROP TABLE demo;` | Runs a second SQL statement |
| `--` | Comments out the rest of the original query |

### How I found the cause

1. The error mentions "words your rule looks for", so I checked whether my rule depended on keywords. It did not.
2. I read the condition line by line. On paper, this request should alert, because there is extra text after the 8 digits.
3. The logic looked right, so I questioned how the regex was applied. The start of the request, `ref=TX12345678`, is a valid reference.
4. With help from an AI assistant, the filter was compared outside the lab using two kinds of matching:

| Request | Whole match | Partial match |
|---|---|---|
| `ref=TX12345678` | No alert | No alert |
| `ref=' OR 1=1--` | Alert | Alert |
| `ref=TX88000013'` | Alert | **Missed** |
| `ref=TX12345678'; SELECT 1; --` | Alert | **Missed** |

Partial matching explained the failure. The converter's output then confirmed it:

```text
not (url.query rlike ".*(ref=(TX[0-9]{8}|MC[0-9]{6})).*" ...)
```

The converter had added `.*` on both sides of my regex, which means "anything before and anything after". My filter was really saying "ignore every request that **contains** a valid reference", so SQL added after a valid reference was treated as safe.

### The fix

I added a block that alerts when there is extra text around the reference:

```yaml
extra_text:
  url.query|re: '(.+ref=.*|.*ref=(TX[0-9]{8}|MC[0-9]{6}).+)'
```

- `.+ref=.*` means there is something **before** `ref=`.
- `.*ref=(...).+` means there is something **after** a valid reference.

## 7. Final rule

```yaml
detection:
  selection:
    url.path|re: '/[Tt][Rr][Aa][Cc][Kk][.][Aa][Ss][Pp][Xx]'
  extra_text:
    url.query|re: '(.+ref=.*|.*ref=(TX[0-9]{8}|MC[0-9]{6}).+)'
  filter_url_query:
    url.query|re: 'ref=(TX[0-9]{8}|MC[0-9]{6})'
  filter_no_query:
    url.query: null
  condition: selection and (extra_text or not 1 of filter_*)
```

In plain English: **alert on a request to the tracking page if there is extra text around the reference, or if the reference is not valid. Ignore requests with no query.**

<img width="1245" height="897" alt="1798409345194_image" src="https://github.com/user-attachments/assets/9c3af144-27f2-4bb3-9329-44dbba611631" />


| Version | Score | True positives | False positives | False negatives | Bypass tests |
|---|---|---|---|---|---|
| Original | 0% | 0 | 0 | 2,295 | Not run |
| First version | 99% | 2,266 | 0 | 29 | 2/4 |
| Final | **100%** | **2,295** | **0** | **0** | **4/4** |

The 29 missed events are gone too. They were probably requests like `ref=TX88000013'`, where a valid reference is followed by extra text.

<img width="1245" height="897" alt="1798409384687_image" src="https://github.com/user-attachments/assets/bc59c355-a246-4a7a-aacd-7960745f2f88" />


## 8. What this rule cannot see

- IIS does not log request bodies, headers or cookies, so an injection sent there is invisible.
- The rule covers one page only.
- A mistyped reference will also alert. So will the QA smoke test, which is expected.

## 9. What I learned

1. **Describe what is normal.** There are two valid shapes, but endless ways to write an injection.
2. **Anything easy to change is an artifact,** even the letter case of a page name.
3. **A good score is not enough.** My rule had 99% and still failed two of the four bypass tests.
4. **Read the converted query.** The Sigma looked right, but the ES|QL that really ran was different. Next time I will check it first.
