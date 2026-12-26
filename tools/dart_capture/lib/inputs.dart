// Files are selected in a protected build. A package config is a lookup
// table, never authority to read a package at an arbitrary location.
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:path/path.dart' as p;
import 'package:pub_semver/pub_semver.dart';
import 'package:yaml/yaml.dart';

const sdk = '3.14.5';
const analyzer = '14.8.0';
const _mib = 1024 * 1024;
final _digest = RegExp(r'^[a-f0-9]{64}$');
final _package = RegExp(r'^[a-z_][a-z0-9_]{0,255}$');
final _unit = RegExp(
  r'^(bin/|lib/|package:([a-z_][a-z0-9_]*)/)(?:[A-Za-z0-9_]+/)*[A-Za-z0-9_]+\.dart$',
);

void require(bool ok) {
  if (!ok) throw const FormatException('Invalid capture input');
}

String _sha(List<int> bytes) => sha256.convert(bytes).toString();

String _absolute(String path) {
  require(path.isNotEmpty && !p.split(path).contains('..'));
  return p.normalize(p.absolute(path));
}

class UnitInput {
  final String uri;
  final String path;
  final String? purl;
  final Uint8List bytes;
  late final String digest = _sha(bytes);
  late final String content = utf8.decode(bytes);

  UnitInput(this.uri, this.path, this.purl, this.bytes) {
    require(
      bytes.isNotEmpty &&
          !(bytes.length >= 3 &&
              bytes[0] == 239 &&
              bytes[1] == 187 &&
              bytes[2] == 191),
    );
    require(
      !content.contains('\x00') && !content.contains(RegExp(r'\r(?!\n)')),
    );
  }
}

class Inputs {
  final String app;
  final String approval;
  final String output;
  final String cache = _absolute(Platform.environment['PUB_CACHE']!);
  late final String config = p.join(app, '.dart_tool', 'package_config.json');
  late final String buildDigest;
  final units = <UnitInput>[];
  final _files = <String, (int, String)>{};

  Inputs(List<String> args)
    : app = _absolute(args[0]),
      approval = _absolute(args[1]),
      output = _absolute(args[2]) {
    for (final root in [app, cache]) {
      require(!p.isWithin(root, output) && !p.isWithin(root, approval));
    }
    require(!p.isWithin(app, cache) && !p.isWithin(cache, app));
    _checkPaths();
    final receipt = jsonDecode(utf8.decode(_read(approval, 4096))) as Map;
    require(
      receipt.length == 4 &&
          receipt['schema'] is int &&
          receipt['schema'] == 1 &&
          _digest.hasMatch(receipt['deps_sha256']),
    );
    buildDigest = _files[approval]!.$2;
    final manifest = _read(p.join(app, 'pubspec.yaml'), _mib);
    final lock = _read(p.join(app, 'pubspec.lock'), 16 * _mib);
    require(
      _sha(manifest) == receipt['manifest_sha256'] &&
          _sha(lock) == receipt['lock_sha256'],
    );
    final project = loadYaml(utf8.decode(manifest)) as Map;
    final packages = loadYaml(utf8.decode(lock))['packages'] as Map;
    _checkConfig(project, packages);

    final names = <String>{};
    final identities = <(String?, String)>{};
    var remaining = 32 * _mib;
    for (final uri in args.skip(3)) {
      final match = _unit.firstMatch(uri)!;
      require(
        uri.length <= 512 &&
            names.add(uri.toLowerCase()) &&
            uri.startsWith('bin/') == units.isEmpty,
      );
      final package = match[2];
      String? purl;
      String path;
      if (package == null) {
        path = p.join(app, p.fromUri(uri));
      } else {
        final row = packages[package];
        require(row['dependency'] != 'direct dev');
        final String version = row['version'];
        purl = 'pkg:pub/$package@' + version.replaceAll('+', '%2B');
        path = p.join(
          cache,
          'hosted',
          'pub.dev',
          '$package-$version',
          'lib',
          p.fromUri(uri.substring(match[1]!.length)),
        );
      }
      final data = _read(path, 2 * _mib);
      remaining -= data.length;
      final unit = UnitInput(uri, path, purl, data);
      require(remaining >= 0 && identities.add((purl, unit.digest)));
      units.add(unit);
    }
  }

  void _checkPaths() {
    // Refuse existing outputs (including dangling symlinks) and overrides.
    for (final path in [output, p.join(app, 'pubspec_overrides.yaml')]) {
      require(
        FileSystemEntity.typeSync(path, followLinks: false) ==
            FileSystemEntityType.notFound,
      );
    }
    final parent = p.dirname(output);
    require(p.equals(Directory(parent).resolveSymbolicLinksSync(), parent));
  }

  Uint8List _read(String path, int limit) {
    final file = File(path);
    require(
      p.equals(path, file.resolveSymbolicLinksSync()) &&
          file.lengthSync() <= limit,
    );
    final bytes = file.readAsBytesSync();
    require(bytes.length <= limit);
    _files[path] = (limit, _sha(bytes));
    return bytes;
  }

  // Pub uses the SDK lower bound for each package's language version. This
  // check does not try to solve the dependency constraints again.
  void _checkLanguage(Map spec, Map item) {
    final constraint = VersionConstraint.parse(spec['environment']['sdk']);
    require(constraint.allows(Version.parse(sdk)));
    final min = (constraint as VersionRange).min!;
    require(item['languageVersion'] == '${min.major}.${min.minor}');
  }

  void _checkConfig(Map project, Map lock) {
    final root = project['name'] as String;
    final configData = jsonDecode(utf8.decode(_read(config, 16 * _mib))) as Map;
    final packages = configData['packages'] as List;
    require(
      _package.hasMatch(root) &&
          !lock.containsKey(root) &&
          lock.length <= 10000 &&
          configData['configVersion'] == 2 &&
          configData['generator'] == 'pub' &&
          configData['generatorVersion'] == sdk &&
          configData['pubCache'] == Uri.file(cache).toString() &&
          packages.length == lock.length + 1,
    );
    final seen = <String>{};
    for (final item in packages) {
      final name = item['name'] as String;
      require(
        _package.hasMatch(name) &&
            seen.add(name) &&
            item['packageUri'] == 'lib/',
      );
      if (name == root) {
        require(item['rootUri'] == '../');
        _checkLanguage(project, item);
        continue;
      }
      final row = lock[name];
      final String version = row['version'];
      final desc = row['description'];
      require(
        row['source'] == 'hosted' &&
            desc['name'] == name &&
            desc['url'] == 'https://pub.dev' &&
            _digest.hasMatch(desc['sha256']) &&
            RegExp(r'^[0-9A-Za-z.+-]{1,256}$').hasMatch(version),
      );
      final folder = p.join(cache, 'hosted', 'pub.dev', '$name-$version');
      require(item['rootUri'] == Uri.file(folder).toString());
      final checksum = p.join(
        cache,
        'hosted-hashes',
        'pub.dev',
        '$name-$version.sha256',
      );
      require(utf8.decode(_read(checksum, 128)).trim() == desc['sha256']);
      final spec = loadYaml(
        utf8.decode(_read(p.join(folder, 'pubspec.yaml'), _mib)),
      );
      require(spec['name'] == name && spec['version'] == version);
      _checkLanguage(spec, item);
    }
  }

  void publish(Map<String, Object> calls) {
    // Re-read selected files before making any output visible.
    _checkPaths();
    for (final path in _files.keys.toList()) {
      final (limit, digest) = _files[path]!;
      require(_sha(_read(path, limit)) == digest);
    }
    final bytes = utf8.encode(jsonEncode(calls));
    require(bytes.length <= 16 * _mib);
    final staging = Directory(p.dirname(output))
        .createTempSync('.dart-capture-');
    try {
      final sources = Directory(p.join(staging.path, 'sources'))..createSync();
      for (final unit in units) {
        File(p.join(sources.path, unit.digest + '.dart'))
            .writeAsBytesSync(unit.bytes);
      }
      File(p.join(staging.path, 'calls.json')).writeAsBytesSync(bytes);
      _checkPaths();
      staging.renameSync(output);
    } finally {
      if (staging.existsSync()) staging.deleteSync(recursive: true);
    }
  }
}

Future<void> checkTools() async {
  require(Platform.version.split(' ').first == sdk);
  final source = await Isolate.resolvePackageUri(
    Uri.parse('package:analyzer/dart/ast/ast.dart'),
  );
  final file = File.fromUri(source!.resolve('../../../pubspec.yaml'));
  final manifest = loadYaml(file.readAsStringSync());
  require(manifest['name'] == 'analyzer' && manifest['version'] == analyzer);
}
