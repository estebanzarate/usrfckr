# usrfckr

Username list generator for security audits and user enumeration.

Takes a list of full names, usernames or emails and generates candidate
usernames using common enterprise naming conventions. Built for feeding
tools like kerbrute, ffuf, hydra, smtp-user-enum, or any other enumeration
workflow that needs a wordlist of likely usernames.

## Features

- Auto-detects whether each input line is a full name, a username or an
  email, with manual override via `--format`
- 12 predefined username patterns based on real-world naming conventions
  (first.last, flast, firstlast, and others)
- Optional `@domain` suffix for every generated username
- Optional numeric collision suffixes (jdoe1, jdoe01)
- Accent stripping and normalization for non-ASCII names
- Configurable case variants (lower, upper, capitalized), all three by default
- Duplicate usernames are always removed

## Requirements

Python 3.10+. No external dependencies.

## Usage

```
python3 usrfckr.py -i input.txt
```

Input file, one entry per line:

```
John Doe
Jane Smith
jdoe_existing
maria.gonzalez@acme.com
```

### Options

```
-i, --input-file FILE     Input file (required)
-o, --output-file FILE    Output file (default: stdout)
-f, --format FORMAT       Force line format: auto, fullname, username, email
-r, --rules RULES         Comma-separated pattern names, or 'all' (default)
-l, --list-rules          List available patterns and exit
-d, --domain DOMAIN       Append @DOMAIN to every generated username
-c, --collisions SPEC     Add numeric suffixes, e.g. '1,01' or '1-3'
-u, --case CASE           Comma-separated case variants: lower, upper,
                          capitalized (default: all three)
```

### Examples

List available patterns:

```
python3 usrfckr.py --list-rules
```

Generate only two patterns, with a domain suffix:

```
python3 usrfckr.py -i input.txt -r flast,first.last -d corp.local
```

Add collision suffixes and write to a file:

```
python3 usrfckr.py -i input.txt -c 1-3 -o usernames.txt
```

Force every line to be treated as an already-formed username:

```
python3 usrfckr.py -i input.txt -f username
```

Restrict output to a single case variant:

```
python3 usrfckr.py -i input.txt -u lower
```

## Pattern reference

| Pattern      | Example    |
|--------------|------------|
| first.last   | john.doe   |
| f.last       | j.doe      |
| flast        | jdoe       |
| firstlast    | johndoe    |
| last.first   | doe.john   |
| lastf        | doej       |
| lastfirst    | doejohn    |
| first_last   | john_doe   |
| first-last   | john-doe   |
| first        | john       |
| last         | doe        |
| firstl       | johnd      |
