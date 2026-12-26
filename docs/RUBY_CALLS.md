# Review Ruby singleton methods in a Bundler lock

The development CLI can follow explicit calls such as `Bridge.route`
from an approved entry to an advisory-specific method in a locked gem.
Use this review when a trusted producer can identify the class or module
that supplies each method. The ordinary lockfile scan works without
source, Ruby or Bundler.

## Choose a supported selection

Start with one `Gemfile.lock` containing a single RubyGems.org source
and the single `ruby` platform. Every spec must have one numeric release
version, consistent constraints and a dependency path from the declared
roots. This example follows a transitive dependency.

```text
GEM
  remote: https://rubygems.org/
  specs:
    demo-bridge (1.0.0)
      demo-codec (~> 1.2)
    demo-codec (1.2.3)

PLATFORMS
  ruby

DEPENDENCIES
  demo-bridge (~> 1.0)
```

A second platform can select a different gem build. The dedicated review
rejects multiple platforms, conflicting versions, native variants, Git
or path sources and unsupported lock layouts. Run plain `depreach ci`
to retain the available inventory and gaps for those projects.

## Approve the loaded definitions

Use an independently trusted build to confirm the installed versions,
active groups and source ownership. This model starts **after loading**.
Confirm that the reviewed definitions are unique and have not been
replaced by other files, framework hooks or monkey patches. The lock
does not authenticate loaded code. Keep one reviewed owner per source
file and include the entry, intermediate methods and target.

For a concrete example, `App.run` calls `Bridge.route` and that method
calls `::Codec.decode`. They can be defined in separate files as follows.

```ruby
# app.rb
module App
  def self.run
    Bridge.route
  end
end

# bridge.rb
module Bridge
  def self.route
    ::Codec.decode
  end
end

# codec.rb
module Codec
  def self.decode
    :decoded
  end
end
```

Stage the original bytes in a private directory. This example assumes
the reviewed files have already been collected from the trusted build.

```bash
set -eu
sources="$(mktemp -d)"
for file in app.rb bridge.rb codec.rb; do
  digest="$(sha256sum < "$file" | cut -d' ' -f1)"
  cp -- "$file" "$sources/$digest.rb"
  printf '%s\n' "$digest"
done
sha256sum Gemfile.lock
```

Place only `Gemfile.lock` in the inventory directory. Keep both the
source directory and `ruby-review.json` outside the inventory and
output. Record the verified SHA-256 values as lowercase hexadecimal.
The example advisory ID is synthetic.

```json
{
  "schema": 1,
  "lock_sha256": "<lock digest>",
  "platform": "ruby",
  "entry": "App.run",
  "files": [
    {"purl": "root", "owner": "App", "sha256": "<app digest>"},
    {"purl": "pkg:gem/demo-bridge@1.0.0", "owner": "Bridge", "sha256": "<bridge digest>"},
    {"purl": "pkg:gem/demo-codec@1.2.3", "owner": "Codec", "sha256": "<codec digest>"}
  ],
  "targets": [
    {"purl": "pkg:gem/demo-codec@1.2.3", "advisory": "TEST-OLD", "symbol": "Codec.decode"}
  ]
}
```

## Run and interpret

Install the extra from a trusted development checkout before scanning.
The CLI image includes it. The bundled npm launcher requests it when
using `--ruby-reviewed-targets`. Preinstall the extra for a custom
`DEPREACH_PYTHON`.

```bash
python -m pip install '.[ruby]'
depreach ci inventory --offline --advisories advisories.json \
  --ruby-reviewed-targets ruby-review.json --ruby-sources "$sources" \
  --fail-on high -o reports/ruby-review
```

The scanner parses source bytes without running the application or
invoking Ruby, Bundler, `require` or `load`. In `index.html` expand
the finding to see the reviewed method path, gem versions and line
numbers. `summary.json` includes `projects[].ruby_calls`. Findings
and SARIF properties include `ruby_call_evidence`.

| Status | Example |
| --- | --- |
| `reachable` | The example leads from `App.run` through `Bridge.route` to `Codec.decode`. |
| `no_path_found` | The reviewed bridge calls only another resolved method. |
| `unknown` | `Codec.send(:decode)`, an unresolved receiver, block or uncertain earlier call prevents a negative. |
| `unsupported` | No review matches this gem version and advisory. |

The supported subset covers explicit singleton methods, constant
receivers, `self` and simple literal control flow. Ambiguous lexical
lookup, dynamic dispatch and arbitrary initialization are outside
the model. Unsupported declarations can reject the review. Limits are
256 files, 1 MiB per file, 8 MiB total, 20,000 methods, 100,000 inspected
edges and 64 calls of depth. Up to eight witnesses are retained per
finding. Policy and the original lockfile findings stay unchanged.
A static path alone cannot establish runtime behavior or exploitability.
