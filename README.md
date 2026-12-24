# ByteSilicon Watch: send SBOM

Sends the SBOM of a release to [ByteSilicon Watch](https://watch.bytesilicon.net). Watch records the release, checks every component against public vulnerability data, and the result appears in the job. **Only the fields the scan needs leave your runner.** You can see them first, without an account.

## Use it

```yaml
name: Send release to Watch
on:
  push:
    tags: ["v*"]
permissions:
  contents: read
jobs:
  watch:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: bytesilicon/watch-action@v1
        with:
          token: ${{ secrets.BSWATCH_TOKEN }}
          product: "My product"
          sbom: sbom/bom.json
```

1. In Watch, add the product. Under **Organisation › API tokens**, create a token with the scope **upload**. API access is part of the Pro and Enterprise plans.
2. In your repository, save it under **Settings › Secrets and variables › Actions** as `BSWATCH_TOKEN`.
3. Push a tag, for example `v1.0.0`.

If a job builds your firmware, add the step after the build and give it the output folder, for example `sbom: build/tmp/deploy` for Yocto.

## See first what would be sent

```yaml
      - uses: bytesilicon/watch-action@v1
        with:
          sbom: sbom/bom.json
          preview: true
      - uses: actions/upload-artifact@v7
        with:
          name: watch-preview
          path: watch-preview
```

Nothing is sent, and no token is needed. The artifact holds exactly what Watch would get, byte for byte.

## What is sent

No file is sent as it is. The action recognises files by their content and writes new ones with these fields:

| From | Sent |
|---|---|
| SBOM (CycloneDX, SPDX 2, SPDX 3) | For each component: name, version, type, package URL, CPE, licence, checksums, supplier (a company's name) and its identifier in the file. Which component depends on which. Name, version and time of the SBOM, and the tool that made it |
| Decisions of your build (VEX, Yocto `CVE_STATUS` and cve-check) | CVE id, state, and the reason you wrote |
| Kernel `.config` | Which options are on. For text and number options only that they are set, not their value |
| Lists of compiled files | Paths inside the source tree of the kernel and the boot loader |
| The kernel's origin | Only with `compare-kernel: true`: the address of the kernel's public repository, the vendor's commit, and the number of your patches or commits on top. Never their names, authors or content. An address on any other host than the known public ones is not sent |
| The run | Version, date and run number. The commit and the addresses of the repository and the run, unless you set `build-info: false` |

## What is not sent

- Source code, firmware images, logs, and every file that is not one of the above. A `credentials.json` or a `.conf` in the folder stays where it is.
- People: authors, contacts and email addresses.
- Addresses and paths: download and repository links in the SBOM, folders of the build machine, files on the device.
- Descriptions, comments, copyright and licence texts, and every field this page does not name, also when a tool adds a new one.
- Other variables from `bitbake -e` or recipes, and values such as the kernel's command line.

If something that looks like a key or a token is found in a field that would be sent, the action stops and sends nothing.

The words you write as a reason for a CVE decision are sent as they are, without email addresses. Component names are sent too: they are what is checked. If a name itself is confidential, change it in the SBOM.

## Which security fixes is the vendor's kernel missing?

```yaml
          compare-kernel: true
```

Chip vendors ship their own Linux kernel, often months behind the public one. With Product Security Hub, Watch loads the vendor's public kernel, looks for the
code of every public fix in it, and lists those your product is missing. It takes one to three minutes and never fails the job.

The comparison needs the **vendor's commit your kernel is based on**:

| Your kernel | What to set |
|---|---|
| Yocto with an SPDX 3 SBOM | Nothing. The SBOM names the commit, and how many patches your recipes put on top |
| Your own private Git copy | `kernel-vendor`, and `kernel-source` with the folder of the copy. Check it out with its history (`fetch-depth: 0`) |
| Your own public copy on GitHub or GitLab | `kernel-repository` and `kernel-commit` with your own commit: then your patches are compared too |
| Anything else | `kernel-vendor`, `kernel-commit` and `kernel-own-patches` |

```yaml
          compare-kernel: true
          kernel-vendor: ti
          kernel-source: linux
```

Your own patches are not compared, because we never see them, and the report says so: "7 patches on top". A security fix among them counts as missing until you record it
as fixed. `kernel-source` needs Git; it loads the vendor's list of commits into a temporary folder and tells the vendor's server nothing about your copy.

## Settings

| Input | Default | Meaning |
|---|---|---|
| `token` | | Upload token, from a secret |
| `product` | | Product in Watch: id or exact name |
| `sbom` | `sbom` | SBOM file, build folder or archive |
| `version` | the tag without `v` | Version of the release |
| `kernel-config` | | The kernel's full `.config`: sets aside kernel CVEs your board does not build |
| `fail-on` | | `P0` or `P0,P1` fails the job for such findings. Empty only reports |
| `fail-on-known-exploited` | `false` | Also fail for vulnerabilities used by attackers |
| `fail-on-modification` | `false` | Also fail while nobody has decided whether the release needs a new CRA assessment (Product Security Hub) |
| `compare-kernel` | `false` | Compare your chip vendor's kernel with the newest version of its line (Product Security Hub) |
| `kernel-commit` | from the SBOM | The vendor's commit your kernel is based on, not one of your own |
| `kernel-vendor` | from the SBOM | `ti`, `nxp`, `raspberrypi`, `st`, `amd`, `altera`, `microchip`, `renesas`, `rockchip`, `yocto` or `stable` |
| `kernel-repository` | | Instead of a vendor: a public repository on github.com or gitlab.com |
| `kernel-source` | | Your own Git copy of the kernel: the vendor's commit is found in its history |
| `kernel-own-patches` | | `true` or `false`: do you add your own patches? Only needed when nothing else shows it |
| `build-info` | `true` | `false` leaves out the commit and the repository's and the run's address |
| `preview` | `false` | `true` writes to `watch-preview` and sends nothing |
| `vex-file` | | Write the release's VEX to this file |
| `url` | `https://watch.bytesilicon.net` | Your Watch |

Outputs: `result` (`passed` or `failed`), and with Product Security Hub `applies`, `needs-review`, `record-url`, `kernel-fixes-missing` and `kernel-fixes-urgent`.

## Security

- The action is two files, `action.yml` and `bswatch-upload.py`, with no dependencies and no downloads. Read them, and pin the commit instead of the tag if your rules ask for it.
- The token is sent only to your Watch, only over HTTPS, and never to a redirect. An upload token can send releases and read results, nothing else.
- GitHub gives secrets to no pull request from a fork, so run it on tags, not on `pull_request`.
- The job needs only `contents: read`.

Runs on Linux, macOS and Windows runners with Python 3.9 or later, which GitHub's own runners have.

Questions, or found a problem? Write to hello@bytesilicon.net. Please report a security problem there too, not in a public issue.

## Licence

[Apache License 2.0](LICENSE). The licence covers this action's code, not the names and logos of ByteSilicon.
