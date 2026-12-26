"""Exercise the installed optional grammars on tiny, inert source files."""
from pathlib import Path
import sys


def main():
    import tree_sitter
    import tree_sitter_javascript as js
    import tree_sitter_php as php
    import tree_sitter_ruby as ruby
    import tree_sitter_rust as rust
    import tree_sitter_typescript as ts

    for module in (tree_sitter, js, php, ruby, rust, ts):
        if not Path(module.__file__).resolve().is_relative_to(Path(sys.prefix).resolve()):
            raise SystemExit(f"{module.__name__} loaded from outside the scanner environment")
    for language, grammar, sample in (
        ("JavaScript", js.language, b"const a = 1;"),
        ("TypeScript", ts.language_typescript, b"const a: number = 1;"),
        ("TSX", ts.language_tsx, b"const a = <div />;"),
        ("PHP", php.language_php, b"<?php echo 1;"),
        ("Ruby", ruby.language, b"puts 1"),
        ("Rust", rust.language, b"fn main() {}"),
    ):
        parser = tree_sitter.Parser(tree_sitter.Language(grammar()))
        root = parser.parse(sample).root_node
        if root.has_error or not root.named_child_count or root.end_byte != len(sample):
            raise SystemExit(f"Could not parse the {language} example")
        print(f"Verified {language} grammar")


if __name__ == "__main__":
    main()
