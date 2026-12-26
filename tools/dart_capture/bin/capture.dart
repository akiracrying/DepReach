// Run only in an isolated trusted build, with the capture tool's locked
// package configuration. The project is resolved with the analyzer, never run.
import 'dart:io';

import 'package:analyzer/dart/analysis/analysis_context_collection.dart';
import 'package:analyzer/dart/analysis/results.dart';
import 'package:analyzer/dart/ast/ast.dart';
import 'package:analyzer/dart/element/element.dart';
import 'package:analyzer/diagnostic/diagnostic.dart';
import 'package:depreach_dart_capture/inputs.dart';
import 'package:path/path.dart' as p;

final _name = RegExp(r'^[A-Za-z_][A-Za-z0-9_]{0,255}$');
const _unsupported = 'dart_unsupported_body';
const _dynamic = 'dart_dynamic_dispatch';
const _unresolved = 'dart_unresolved_call';
const _outside = 'dart_unselected_source';

class _Declaration {
  final UnitInput unit;
  final FunctionDeclaration node;
  _Declaration(this.unit, this.node);
  FunctionBody get body => node.functionExpression.body;
  Map<String, Object> get identity => {
    'uri': unit.uri,
    'offset': node.name.offset,
  };
  bool get synchronous =>
      body.isSynchronous && !body.isGenerator && body is! EmptyFunctionBody;
}

class _Capture {
  final Map<TopLevelFunctionElement, _Declaration> declarations = {};
  final Map<UnitInput, List<_Declaration>> functions = {};
  final Set<String> selected = {};
  int sites = 0;
  late _Declaration entry;

  void index(UnitInput unit, ResolvedUnitResult result) {
    require(
      result.isLibrary &&
          result.content == unit.content &&
          result.path == unit.path &&
          result.libraryElement.fragments.length == 1 &&
          !result.diagnostics.any(
            (diagnostic) => diagnostic.severity == Severity.error,
          ),
    );
    if (unit.purl != null) require(result.uri.toString() == unit.uri);
    for (final directive in result.unit.directives) {
      if (directive is NamespaceDirective)
        require(directive.configurations.isEmpty);
      require(directive is! PartDirective);
    }
    selected.add(unit.path);
    final rows = functions[unit] = [];
    for (final node
        in result.unit.declarations.whereType<FunctionDeclaration>()) {
      final signature = node.functionExpression;
      if (node.isGetter ||
          node.isSetter ||
          node.externalKeyword != null ||
          signature.typeParameters != null ||
          signature.parameters?.parameters.isEmpty != true ||
          !_name.hasMatch(node.name.lexeme))
        continue;
      final element = node.declaredFragment!.element as TopLevelFunctionElement;
      require(
        !declarations.containsKey(element) &&
            element.isOriginDeclaration &&
            element.fragments.length == 1 &&
            element.firstFragment.nameOffset == node.name.offset &&
            element.firstFragment.libraryFragment.source.fullName ==
                unit.path &&
            rows.length < 20000 &&
            declarations.length < 50000,
      );
      final declaration = _Declaration(unit, node);
      declarations[element] = declaration;
      rows.add(declaration);
      if (unit.uri.startsWith('bin/') && node.name.lexeme == 'main') {
        require(result.libraryElement.entryPoint == element);
        entry = declaration;
      }
    }
  }

  Map<String, Object> _function(_Declaration caller) {
    final calls = <Map<String, Object>>[];
    String? follow(Expression expression) {
      if (expression is! MethodInvocation) {
        return expression is FunctionExpressionInvocation
            ? _dynamic
            : _unsupported;
      }
      final receiver = expression.target;
      PrefixElement? prefix;
      if (receiver != null) {
        if (receiver is! SimpleIdentifier || receiver.element is! PrefixElement)
          return _dynamic;
        if (!_name.hasMatch(receiver.name)) return _unsupported;
        prefix = receiver.element as PrefixElement;
        if (prefix.fragments.any((fragment) => fragment.isDeferred))
          return _unsupported;
      }
      if (expression.isCascaded ||
          expression.isNullAware ||
          expression.typeArguments != null ||
          expression.argumentList.arguments.isNotEmpty)
        return _unsupported;
      final method = expression.methodName;
      final element = method.element;
      if (element is! TopLevelFunctionElement) return _unresolved;
      final target = declarations[element];
      if (target == null) {
        final path = element.firstFragment.libraryFragment.source.fullName;
        return selected.contains(path) ? _unsupported : _outside;
      }
      if (!target.synchronous || target.node.name.lexeme != method.name)
        return _unsupported;
      if (caller.unit != target.unit) {
        // Re-exports can change the package hop. Require a direct import of
        // the defining library with the actual prefix used by this call.
        final library = caller.node.declaredFragment!.libraryFragment;
        if (!library.libraryImports.any(
          (i) =>
              i.prefix?.element == prefix &&
              i.importedLibrary == element.library &&
              i.namespace.definedNames2[method.name] == element,
        ))
          return _unresolved;
      }
      require(++sites <= 100000);
      calls.add({'offset': method.offset, 'target': target.identity});
      return null;
    }

    // Only retain the proven prefix. Continuations through other functions
    // are additionally bounded by the consuming scanner across the full graph.
    final body = caller.body;
    String? gap;
    if (!caller.synchronous) {
      gap = _unsupported;
    } else if (body is ExpressionFunctionBody) {
      gap = follow(body.expression);
    } else if (body is BlockFunctionBody) {
      for (final statement in body.block.statements) {
        gap = statement is ExpressionStatement
            ? follow(statement.expression)
            : _unsupported;
        if (gap != null) break;
      }
    } else {
      gap = _unsupported;
    }
    return {
      'symbol': caller.node.name.lexeme,
      'offset': caller.node.name.offset,
      'calls': calls,
      'gaps': [?gap],
    };
  }

  Map<String, Object> export(Inputs inputs) => {
    'format': 'depreach.dart.calls',
    'schema_version': 1,
    'sdk': sdk,
    'analyzer': analyzer,
    'pub_build_sha256': inputs.buildDigest,
    'entry': entry.identity,
    'units': [
      for (final unit in inputs.units)
        {
          'uri': unit.uri,
          'purl': unit.purl,
          'sha256': unit.digest,
          'functions': functions[unit]!.map(_function).toList(),
        },
    ],
  };
}

Future<void> main(List<String> args) async {
  try {
    require(args.length >= 4 && args.length <= 515);
    await checkTools();
    final inputs = Inputs(args);
    final capture = _Capture();
    final path = inputs.units.first.path;
    final collection = AnalysisContextCollection(includedPaths: [path]);
    try {
      final context = collection.contextFor(path);
      require(p.equals(context.contextRoot.packagesFile!.path, inputs.config));
      final session = context.currentSession;
      for (final unit in inputs.units) {
        final result = await session.getResolvedUnit(unit.path);
        capture.index(unit, result as ResolvedUnitResult);
      }
    } finally {
      await collection.dispose();
    }
    inputs.publish(capture.export(inputs));
  } catch (_) {
    stderr.writeln(
      'Dart capture failed. Check pinned tools, approved inputs, source selection and analyzer diagnostics.',
    );
    exitCode = 1;
  }
}
