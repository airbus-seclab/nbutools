# `nbutools`

`nbutools` is a Python toolbox that aims to assist security audits and analysis
of [NetBackup](https://www.veritas.com/protection/netbackup) infrastructures. It
provides tools to map out the exposed attack surface, to collect deployment
information (e.g. configuration values, accessible services, etc.) and more. It
also includes a set of utilities to help study NetBackup services relying on
custom protocols and "beginner's guides" to using native NetBackup tools
relevant for offensive activities.

Though most tools do not require any form of authentication (simple network
access to the targets), others require specific privileges or access to
components of the NetBackup infrastructure.

**Note:** this toolbox has been designed, used and tested against the following
NetBackup versions: `8.2`, `8.3` and `9.0`. The toolbox may not work properly on
other versions. Moreover, it is not designed to include any form of exploit.


## Installation

### Packages required

`nbutools` supports Python 3.11 and newer (including Python 3.14) and relies on
the modules listed in [`requirements.txt`](requirements.txt).

If an existing checkout reports that `asyncio.TaskGroup` is missing, check
the interpreter with `python -VV`. Both `asyncio.TaskGroup` and
`asyncio.timeout` require Python 3.11 or later. Create a virtual environment
with a supported interpreter and install the project there.

One dependency is not a Python package and has to come from the system,
because `pip` cannot supply it:

* **graphviz**, for `nbumap --plot`. The `graphviz` Python package is only a
  binding; rendering needs the `dot` executable.

```bash
$ sudo apt update
$ sudo apt install python3 python3-venv graphviz
```

### Basic installation

These tools are command-line applications, so the least intrusive way to
install them is `pipx`, which puts the project in its own virtual environment
and exposes only its commands:

```bash
$ sudo apt install pipx
$ pipx install .
$ pipx ensurepath     # once, to put ~/.local/bin on PATH
```

That installs the three commands `nbuscan`, `nbumap` and `nbudbdump`. The `.`
is the path to this checkout; to install the published version without
cloning it at all, name the repository instead:

```bash
$ pipx install git+https://github.com/airbus-seclab/nbutools
```

`uv` does the same thing, faster, with `uv tool install .` or the same URL.

Plain `pip` works too, but install into a virtual environment rather than the
system interpreter:

```bash
$ python3 -m venv ~/.venvs/nbutools
$ ~/.venvs/nbutools/bin/pip install .
```

Note that `pip3 install .` outside a virtual environment is refused on Debian
12, Ubuntu 23.04 and later, which mark the system interpreter as externally
managed (PEP 668). Use `pipx` or a virtual environment rather than
`--break-system-packages`.

### Development

A development environment can be setup using `pip`, in a virtual environment,
so that edits to the checkout take effect without reinstalling:

```bash
$ python3 -m venv .venv
$ .venv/bin/pip install --editable .
$ .venv/bin/pip install -r requirements-dev.txt
```


## Usage

### Reconnaissance (PreAuthentication)

#### `nbumap`: infrastructure map builder

`nbumap` is a Python script designed to collect information about NetBackup
hosts, including the software version, the type of NetBackup component (client,
primary, media, opscenter) and the associated primary server when relevant. It
then tries to reconstruct a map of the infrastructure with the links between
these hosts.

**Context of usage:**
* Can be used after a network scan resulting in a list of IP responding on port
  `1556`.
* No authentication needed.

```bash
$ nbumap -h
usage: nbumap [-h] [--from-json FILE | --from-gnmap FILE] [-i INPUT] [-v] [-q]
              [-t TIMEOUT] [-j JOBS] [--resume] [-o OUTPUT] [--plot PLOT]
              [--color {auto,always,never}] [-c]
              [targets ...]

NetBackup infrastructure scanner

positional arguments:
  targets               Target hosts

options:
  -h, --help            show this help message and exit
  --from-json FILE      Map saved nbuscan JSON offline
  --from-gnmap FILE     Map open TCP 1556 entries from nmap -oG
  -i, --input INPUT     Input file containing the list of hosts to scan
  -v, --verbose         Run in verbose mode
  -q, --quiet           Disable output on stdout
  -t, --timeout TIMEOUT
                        Network timeout in seconds
  -j, --jobs JOBS       Maximum concurrent host scans
  --resume              Reuse hosts from an existing output CSV
  -o, --output OUTPUT   CSV File output
  --plot PLOT           Infrastructure map file output path
  --color {auto,always,never}
                        Colorize the diagnostic output (default: only on a terminal)
  -c, --no-color        Disable colors, same as --color never
```

To map a saved JSON report offline, run:

```bash
nbumap --from-json report.json -o inventory.csv --plot inventory.png
```

The CSV and map use the roles, versions and primary servers recorded in the
report. Missing values and VNETD availability appear as `Unknown`. For CSV
output alone, use `--plot ''`. PNG rendering requires Graphviz's `dot`.

Use `nbumap --from-gnmap hosts.gnmap -o inventory.csv --plot ''` to import
a saved Nmap grepable report offline. Each address with an explicit open
TCP port 1556 appears once. NetBackup metadata remains unknown.

For example, this command builds a png image representing the hosts listed in
`listening_1556_IPlist.txt`:

```bash
$ cat listening_1556_IPlist.txt 
192.0.2.49
192.0.2.50
192.0.2.51
192.0.2.52
192.0.2.53
192.0.2.60

$ nbumap -i listening_1556_IPlist.txt --plot carto.png
+---------------+----------------+-----------+--------------+---------------+
| Machines      | Type           | Version   | Master       | Vnetd State   |
+===============+================+===========+==============+===============+
| 192.0.2.49    | OpsCenter      | 820000    | -            | -             |
+---------------+----------------+-----------+--------------+---------------+
| 192.0.2.50    | Primary Server | 820000    | nb-primary-a | up            |
+---------------+----------------+-----------+--------------+---------------+
| 192.0.2.51    | Media Server   | 820000    | nb-primary-a | up            |
+---------------+----------------+-----------+--------------+---------------+
| 192.0.2.52    | Client         | 820000    | nb-primary-a | up            |
+---------------+----------------+-----------+--------------+---------------+
| 192.0.2.53    | Client         | 820000    | nb-primary-a | up            |
+---------------+----------------+-----------+--------------+---------------+
| 192.0.2.60    | Primary Server | 820000    | nb-primary-b | up            |
+---------------+----------------+-----------+--------------+---------------+
| nb-primary-a  | Unknown        | Unknown   | Unknown      | DNS           |
+---------------+----------------+-----------+--------------+---------------+
| nb-primary-b  | Unknown        | Unknown   | Unknown      | DNS           |
+---------------+----------------+-----------+--------------+---------------+
```

![](img/carto.png "`carto.png` generated by `nbumap`").


#### `nbuscan`: Information collector

`nbuscan` performs an unauthenticated remote scan of the given list of NetBackup
hosts to determine their version, role and, if relevant, their associated
primary server. It is more exhaustive than `nbumap` and thus serves a
complimentary role.

Usage:

```bash
$ nbuscan -h
usage: nbuscan [-h] [-j JOBS] [-v] [-q] [-l {DEBUG,INFO,WARNING,ERROR,CRITICAL}]
               [-t TIMEOUT] [-f {plain,json}] [-i INPUT] [-o OUTPUT]
               [--color {auto,always,never}] [-c]
               [targets ...]

NetBackup scanner tool

positional arguments:
  targets               Target hosts

options:
  -h, --help            show this help message and exit
  -j, --jobs JOBS       Maximum concurrent target scans and probes per target
  -v, --verbose         Show complete results; repeat to add logging (-vv info, -vvv
                        debug)
  -q, --quiet           Run in quiet mode
  -l, --log-level {DEBUG,INFO,WARNING,ERROR,CRITICAL}
                        Set the log level outright, overriding -v (default: WARNING)
  -t, --timeout TIMEOUT
                        Timeout for TCP connections
  -f, --format {plain,json}
                        Output format
  -i, --input INPUT     Input file containing the list of hosts to scan
  -o, --output OUTPUT   Output file
  --color {auto,always,never}
                        Colorize the plaintext output (default: only on a terminal)
  -c, --no-color        Disable colors, same as --color never
```

For example, this command scans information on the `192.0.2.50` host and
prints the output in json format:

```bash
$ nbuscan -f json 192.0.2.50
```

Multiple targets are scanned concurrently. Use `--jobs` to bound both the
number of active target scans and the number of concurrent probes within each
target. Plain-text results are printed as complete per-target blocks when each
scan finishes, and each block is handed over as soon as it is whole, so a scan
piped into a pager or redirected to a file reports as it goes rather than all
at once on exit.

How much detail you get and how much logging you get are set separately:

| | results | logging |
|---|---|---|
| *(default)* | summary | warnings and errors |
| `-v` | complete | warnings and errors |
| `-vv` | complete | progress, as INFO |
| `-vvv` | complete | everything, as DEBUG |
| `-q` | summary | errors only |

So `-v` gives you every field a scan recovered without a single log line in
the way, and `-vv` adds progress reporting on top.

The two settings are independent, and that is the point: `-q` only quietens
the logging, so `-v -q` reports in full while saying almost nothing about the
scan itself. For the log level, `-q` wins over `-l`, which in turn overrides
the `-v` count; the result detail always follows `-v` alone.

Results go to standard output and diagnostics to standard error, so `-f json`
stays machine-readable whatever the log level. Log lines are laid out in
columns — level, target, then the tool or scanner that emitted them — which is
what makes a concurrent scan's output readable when several targets report at
once.

Colour is decided per stream: results are coloured only when standard output
is a terminal, log lines only when standard error is one, so redirecting
either one alone does the right thing. `--color always` or `never` overrides
that, `-c` is short for `--color never`, and the `NO_COLOR` environment
variable is honoured.

`nbumap` also scans live hosts concurrently. Use `--jobs` to limit active
host scans and `--timeout` to set the network timeout. Existing CSV output is
overwritten by default; pass `--resume` to reuse its completed host records.

All three tools share the same log layout and the same `--color` and `-c`
handling, so a log line tells you which target and which scanner it came from
whichever tool produced it. Their `-v` flags differ, though: `nbuscan` is the
only one that separates result detail from log level as above. In `nbumap`,
`-v` raises logging to INFO and `-vv` to DEBUG. `nbudbdump` logs at INFO
already with no flag at all, and `-v` takes it to DEBUG.

### Post-exploitation on primary servers (PostAuthentication, root privileges)

Primary servers are key components of the NetBackup infrastructure, on which
`root` access grants significant post-exploitation capabilities for an attacker.
The following section aims at showcasing how such an access can be leveraged to
perform several tasks, including retrieving files from backups and dumping parts
of a NetBackup database.

#### Relevant resources

Plenty of administrative tools are provided with the NetBackup product, and some
of them can be of interest from a security point of view. Some notes about
interesting commands to know were gathered
[here](./docs/NetBackupForDummies.md).

#### `nbudbdump`: Sybase database hash dumper

`nbudbdump` dumps user hashes from a Linux NetBackup Primary Server database
using local access (or remotely if the database is configured to allow remote
authenticated access), assuming having access to the following files:

* `/usr/openv/var/global/.yekcnedwssap`
* `/usr/openv/db/data/vxdbms.conf`

The database connection uses `pymssql` and its bundled FreeTDS library. No
Java runtime or proprietary `jconn4` JAR is required.

```bash
$ nbudbdump -h
usage: nbudbdump [-h] -k YEKCNEDWSSAP_FILE_PATH -p VXDBMSCONF_FILE_PATH
                 --host HOST [--port PORT] [--format {hashcat,human}]
                 [-v] [--color {auto,always,never}] [-c]

Purpose: Retrieve DBA pwd of NBDB.db and get User Infos

options:
  -h, --help            show this help message and exit
  -k, --yekcnedwssap_file_path YEKCNEDWSSAP_FILE_PATH
                        .yekcnedwssap file path (example:
                        /usr/openv/var/global/.yekcnedwssap)
  -p, --vxdbmsconf_file_path VXDBMSCONF_FILE_PATH
                        vxdbms.conf file path (example:
                        /usr/openv/db/data/vxdbms.conf)
  --host, -H HOST       IP address of the host where the NBDB Sybase Server is running
  --port PORT           Port where the NBDB Sybase Server is running (default: 13785)
  --proxy HOST:PORT     deprecated jConnect option; use TCP forwarding or a
                        transparent proxy
  --format {hashcat,human}
                        Output format (default: hashcat mode 29990)
  -v, --verbose         Run in verbose mode
  --color {auto,always,never}
                        Colorize the diagnostic output (default: only on a terminal)
  -c, --no-color        Disable colors, same as --color never
```

For example, the following command dumps the hashes of a `NBDB.db` Sybase
database from a remote server using port forwarding:

```bash
# Download required files
$ scp -OT root@primary.example.invalid:"/usr/openv/var/global/.yekcnedwssap /usr/openv/db/data/vxdbms.conf" .
# Use port-forwarding to grant access to database port
$ ssh -N -L 127.0.0.1:13785:127.0.0.1:13785 root@primary.example.invalid
# Dump hashes directly in Hashcat mode 29990 format
$ nbudbdump -k .yekcnedwssap -p vxdbms.conf -H 127.0.0.1 > nbdb.hashes

# Crack the resulting file
$ hashcat -m 29990 nbdb.hashes wordlist.txt
```

For indirect access, use SSH port forwarding as above or run the command under
a transparent proxy wrapper. The deprecated `--proxy` jConnect option is not
supported by the FreeTDS backend.

```bash
$ proxwarden -q --single socks5://127.0.0.1:9999 \
    nbudbdump -k .yekcnedwssap -p vxdbms.conf -H nb-primary
```


## To go further

Some other NetBackup protocols were analyzed by AirbusSeclab. The
[network-analysis folder](./network-analysis) contains custom
[pynet](https://github.com/ben-64/pynet) plugins and definitions for custom
[Scapy](https://scapy.net) packets based on our understanding of their formats.

The [`nse`](./nse) script retrieves the NetBackup version and primary server
through VNETD on TCP port 1556. If either field is missing, it queries the
primary server's HTTPS `/netbackup/security/serverinfo` endpoint on the same port.

```bash
nmap -p 1556 --script ./nse/netbackup-vnetd-info.nse TARGET
```


## License

`nbutools` is released under [GPLv2](./LICENSE).


## Associated publications

* [Hexacon 2022 conference](https://2022.hexacon.fr/conference/speakers/#unavoidable_pain)
* [SSTIC 2023 conference](https://www.sstic.org/2023/presentation/analyse_securite_netbackup)
