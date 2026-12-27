// Trusted build helper. Read selected PE metadata and IL without loading any input assembly.
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

internal static class Capture
{
    const int MiB = 1024 * 1024;
    static readonly Regex Identifier = new(@"\A[\p{L}_][\p{L}\p{Nd}_]{0,255}\z");
    static readonly Regex Simple = new(@"\A[A-Za-z0-9_][A-Za-z0-9._-]{0,99}\z");
    static readonly Regex Target = new(@"\Anet(8|9|10)\.0(?:/[A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)*)?\z");

    static void Check(bool ok)
    {
        if (!ok) throw new InvalidDataException();
    }

    static string Digest(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();

    static byte[] Read(string path, int limit)
    {
        Check(!path.StartsWith(@"\\") && !path.StartsWith("//"));
        var file = new FileInfo(path);
        for (var dir = file.Directory; dir != null; dir = dir.Parent)
            Check(!dir.Attributes.HasFlag(FileAttributes.ReparsePoint));
        Check(file.Exists && !file.Attributes.HasFlag(FileAttributes.ReparsePoint)
              && file.Length > 0 && file.Length <= limit);
        var bytes = new byte[file.Length];
        using var stream = file.OpenRead();
        stream.ReadExactly(bytes);
        Check(stream.ReadByte() == -1 && stream.Length == bytes.Length);
        return bytes;
    }

    // Use the canonical assembly identity, including version and public key token.
    // No resolution against the host runtime or its assembly load context.
    static string Identity(AssemblyName name)
    {
        Check(name.Name != null && Simple.IsMatch(name.Name) && !name.Name.Contains("..") && !name.Name.EndsWith('.')
              && name.Version != null
              && name.Version.Revision >= 0 && name.ContentType == AssemblyContentType.Default
              && !name.Flags.HasFlag(AssemblyNameFlags.Retargetable));
        var culture = name.CultureName;
        if (string.IsNullOrEmpty(culture)) culture = "neutral";
        Check(culture.Length <= 64 && Regex.IsMatch(culture, @"\A[A-Za-z]+(?:-[A-Za-z0-9]+)*\z"));
        var token = name.GetPublicKeyToken();
        Check(token == null || token.Length is 0 or 8);
        var hex = token == null || token.Length == 0 ? "null" : Convert.ToHexString(token).ToLowerInvariant();
        return $"{name.Name}, Version={name.Version}, Culture={culture}, PublicKeyToken={hex}";
    }

    readonly record struct Key(string Assembly, string Owner, string Name, string Signature);
    record Edge(string assembly, string owner, string name, string signature, int offset, string opcode);

    sealed class Method(Key key, int token, MethodDefinition def, TypeAttributes type, bool visible)
    {
        public readonly Key Id = key;
        public readonly int Token = token;
        public readonly MethodDefinition Def = def;
        public readonly TypeAttributes Type = type;
        public readonly bool Visible = visible;
        public readonly List<Edge> Calls = new();
        public readonly SortedSet<string> Gaps = new(StringComparer.Ordinal);

        public object Export() => new {
            token = Token, owner = Id.Owner, name = Id.Name, signature = Id.Signature, calls = Calls, gaps = Gaps
        };
    }

    // Primitive ECMA-335 signature elements have the same values as PrimitiveTypeCode.
    // Reject modifiers, varargs, generic parameters and arbitrary type references.
    static string? Element(ref BlobReader reader, bool allowVoid)
    {
        var tag = reader.ReadByte();
        bool array = tag == 0x1d;
        if (array) tag = reader.ReadByte();
        if (tag == 1 && (!allowVoid || array)) return null;
        if (!(tag is >= 1 and <= 14 or 24 or 25 or 28)) return null;
        return ((PrimitiveTypeCode)tag).ToString() + (array ? "[]" : "");
    }

    static string? Signature(MetadataReader md, BlobHandle handle)
    {
        var blob = md.GetBlobReader(handle);
        byte kind = blob.ReadByte();
        if (kind is not (0 or 32)) return null;
        int n = blob.ReadCompressedInteger();
        if (n > 64) return null;
        string? result = Element(ref blob, true);
        if (result == null) return null;
        var parameters = new string[n];
        for (int i = 0; i < n; ++i)
        {
            var parameter = Element(ref blob, false);
            if (parameter == null) return null;
            parameters[i] = parameter;
        }
        Check(blob.RemainingBytes == 0);
        return (kind == 0 ? "static " : "instance ") + result + "(" + string.Join(",", parameters) + ")";
    }

    sealed class Image : IDisposable
    {
        readonly PEReader pe;
        readonly MetadataReader md;
        readonly string hash;
        readonly Guid mvid;
        readonly int? entry;
        readonly bool moduleInitializer;
        readonly Dictionary<MethodDefinitionHandle, Method> methods = new();
        readonly HashSet<string> initializers = new(StringComparer.Ordinal);
        public readonly string Id;
        public Guid Mvid => mvid;
        public int EntrySchema { get; }

        string Text(StringHandle handle)
        {
            Check(md.GetBlobReader(handle).Length <= 4096);
            return md.GetString(handle);
        }

        public Image(byte[] bytes, string? tfm, Dictionary<Key, Method> index)
        {
            hash = Digest(bytes);
            pe = new PEReader(new MemoryStream(bytes, false));
            var cor = pe.PEHeaders.CorHeader ?? throw new InvalidDataException();
            Check(cor.Flags.HasFlag(CorFlags.ILOnly) && !cor.Flags.HasFlag(CorFlags.NativeEntryPoint)
                  && cor.ManagedNativeHeaderDirectory.Size == 0);
            md = pe.GetMetadataReader(MetadataReaderOptions.None,
                new MetadataStringDecoder(new UTF8Encoding(false, true)));
            Check(md.IsAssembly && md.MethodDefinitions.Count <= 20000 && md.TypeDefinitions.Count <= 20000
                  && md.AssemblyReferences.Count <= 4096 && md.AssemblyFiles.Count == 0);
            Id = Identity(md.GetAssemblyDefinition().GetAssemblyName());
            mvid = md.GetGuid(md.GetModuleDefinition().Mvid);
            Check(mvid != Guid.Empty);
            entry = cor.EntryPointTokenOrRelativeVirtualAddress == 0 ? null : cor.EntryPointTokenOrRelativeVirtualAddress;
            Check((tfm == null) == (entry == null));
            if (tfm != null) VerifyFramework(tfm);

            // The global initializer can run before any ordinary method in
            // this module. Its synthetic owner is outside the symbol model.
            var globals = md.GetTypeDefinition(MetadataTokens.TypeDefinitionHandle(1));
            Check(Text(globals.Name) == "<Module>" && globals.Namespace.IsNil);
            moduleInitializer = globals.GetMethods().Any(m => Text(md.GetMethodDefinition(m).Name) == ".cctor");

            var owners = new HashSet<string>(StringComparer.Ordinal);
            foreach (var t in md.TypeDefinitions)
            {
                var type = md.GetTypeDefinition(t);
                string? owner = TypeName(t, out _, out bool visible);
                if (owner == null) continue;
                Check(owners.Add(owner));
                foreach (var handle in type.GetMethods())
                {
                    var def = md.GetMethodDefinition(handle);
                    var name = Text(def.Name);
                    if (name == ".cctor") initializers.Add(owner);
                    if (name is not (".ctor" or ".cctor") && !Identifier.IsMatch(name)) continue;
                    var signature = Signature(md, def.Signature);
                    if (signature == null || def.GetGenericParameters().Count > 0) continue;
                    Check(def.Attributes.HasFlag(MethodAttributes.Static) == signature.StartsWith("static ", StringComparison.Ordinal));
                    Check(name != ".ctor" || signature.StartsWith("instance Void(", StringComparison.Ordinal));
                    Check(name != ".cctor" || signature == "static Void()");
                    var key = new Key(Id, owner, name, signature);
                    var item = new Method(key, MetadataTokens.GetToken(handle), def, type.Attributes, visible);
                    Check(index.Count < 20000 && index.TryAdd(key, item));
                    methods.Add(handle, item);
                }
            }
            Check(methods.Count > 0);
            if (entry != null)
            {
                // Only the CLI header selects the entry. A method named Main
                // elsewhere in the image does not make it an additional root.
                var main = methods.Values.Single(m => m.Token == entry);
                Check(Identifier.IsMatch(main.Id.Name) && main.Id.Signature is
                    "static Void()" or "static Void(String[])" or "static Int32()" or "static Int32(String[])");
                var def = main.Def;
                const MethodAttributes forbidden = MethodAttributes.Abstract | MethodAttributes.Virtual |
                    MethodAttributes.PinvokeImpl | MethodAttributes.SpecialName | MethodAttributes.RTSpecialName;
                const MethodImplAttributes unsupported = MethodImplAttributes.CodeTypeMask |
                    MethodImplAttributes.ManagedMask | MethodImplAttributes.InternalCall | MethodImplAttributes.ForwardRef;
                Check(def.RelativeVirtualAddress != 0 && (def.Attributes & forbidden) == 0
                      && (def.ImplAttributes & unsupported) == MethodImplAttributes.IL
                      && !main.Type.HasFlag(TypeAttributes.Interface));
                CheckEntryAttributes(def.GetCustomAttributes());
                for (var owner = def.GetDeclaringType(); !owner.IsNil; )
                {
                    var type = md.GetTypeDefinition(owner);
                    CheckEntryAttributes(type.GetCustomAttributes());
                    owner = type.GetDeclaringType();
                }
                EntrySchema = main.Id.Name == "Main" ? 1 : 2;
            }
        }

        void CheckEntryAttributes(CustomAttributeHandleCollection attributes)
        {
            Check(attributes.Count <= 256);
            foreach (var handle in attributes)
            {
                var ctor = md.GetCustomAttribute(handle).Constructor;
                if (ctor.Kind != HandleKind.MemberReference) continue;
                var parent = md.GetMemberReference((MemberReferenceHandle)ctor).Parent;
                if (parent.Kind != HandleKind.TypeReference) continue;
                var type = md.GetTypeReference((TypeReferenceHandle)parent);
                if (Text(type.Namespace) == "System.Runtime.CompilerServices")
                    Check(Text(type.Name) is not ("CompilerGeneratedAttribute" or "AsyncStateMachineAttribute"
                        or "IteratorStateMachineAttribute" or "AsyncIteratorStateMachineAttribute"));
                if (Text(type.Namespace) == "System.Runtime.InteropServices")
                    Check(Text(type.Name) != "UnmanagedCallersOnlyAttribute");
            }
        }

        void VerifyFramework(string tfm)
        {
            string? found = null;
            foreach (var handle in md.GetAssemblyDefinition().GetCustomAttributes())
            {
                var attr = md.GetCustomAttribute(handle);
                if (attr.Constructor.Kind != HandleKind.MemberReference) continue;
                var ctor = md.GetMemberReference((MemberReferenceHandle)attr.Constructor);
                if (ctor.Parent.Kind != HandleKind.TypeReference) continue;
                var type = md.GetTypeReference((TypeReferenceHandle)ctor.Parent);
                if (Text(type.Namespace) != "System.Runtime.Versioning"
                    || Text(type.Name) != "TargetFrameworkAttribute") continue;
                Check(found == null && Text(ctor.Name) == ".ctor" && Signature(md, ctor.Signature) == "instance Void(String)");
                Check(type.ResolutionScope.Kind == HandleKind.AssemblyReference);
                var scope = md.GetAssemblyReference((AssemblyReferenceHandle)type.ResolutionScope);
                Check(Text(scope.Name) is "System.Runtime" or "System.Private.CoreLib");
                var value = md.GetBlobReader(attr.Value);
                Check(value.Length <= 2048 && value.ReadUInt16() == 1);
                found = value.ReadSerializedString() ?? throw new InvalidDataException();
            }
            Check(found == ".NETCoreApp,Version=v" + tfm[3..]);
        }

        string? TypeName(EntityHandle handle, out string assembly, out bool visible)
        {
            assembly = Id;
            visible = true;
            var parts = new Stack<string>();
            while (true)
            {
                Check(parts.Count < 32);
                string name, ns;
                EntityHandle parent;
                if (handle.Kind == HandleKind.TypeDefinition)
                {
                    var t = md.GetTypeDefinition((TypeDefinitionHandle)handle);
                    if (t.GetGenericParameters().Count != 0) return null;
                    visible &= (t.Attributes & TypeAttributes.VisibilityMask) is TypeAttributes.Public or TypeAttributes.NestedPublic;
                    name = Text(t.Name);
                    ns = Text(t.Namespace);
                    parent = t.GetDeclaringType();
                }
                else if (handle.Kind == HandleKind.TypeReference)
                {
                    var t = md.GetTypeReference((TypeReferenceHandle)handle);
                    name = Text(t.Name);
                    ns = Text(t.Namespace);
                    parent = t.ResolutionScope;
                }
                else return null;
                if (!Identifier.IsMatch(name)) return null;
                parts.Push(name);
                if (parent.IsNil || parent.Kind == HandleKind.AssemblyReference)
                {
                    if (!parent.IsNil)
                        assembly = Identity(md.GetAssemblyReference((AssemblyReferenceHandle)parent).GetAssemblyName());
                    if (ns.Length > 512 || ns != "" && !ns.Split('.').All(Identifier.IsMatch)) return null;
                    string owner = (ns == "" ? "" : ns + ".") + string.Join("+", parts);
                    return owner.Length <= 512 ? owner : null;
                }
                Check(ns == "");
                handle = parent;
            }
        }

        Key? Reference(EntityHandle handle, Method caller)
        {
            if (handle.Kind == HandleKind.MethodDefinition)
                return methods.GetValueOrDefault((MethodDefinitionHandle)handle)?.Id;
            if (handle.Kind != HandleKind.MemberReference) return null;
            var member = md.GetMemberReference((MemberReferenceHandle)handle);
            string? type = TypeName(member.Parent, out var assembly, out _);
            if (type == null) return null;
            string name = Text(member.Name);
            if (type.StartsWith("System.Reflection.", StringComparison.Ordinal)
                || type is "System.Type" or "System.Activator" or "System.Delegate")
                caller.Gaps.Add("reflection");
            var signature = Signature(md, member.Signature);
            if (signature == null) return null;
            return new Key(assembly, type, name, signature);
        }

        void Resolve(Method caller, Dictionary<Key, Method> index, int token, int offset, string opcode)
        {
            Key? target = Reference(MetadataTokens.EntityHandle(token), caller);
            if (target is not Key key)
            {
                caller.Gaps.Add("unsupported_call");
                return;
            }
            if (key.Owner == "System.Object" && key.Name == ".ctor" && key.Signature == "instance Void()"
                && opcode == "call" && key.Assembly.StartsWith("System.Runtime, ", StringComparison.Ordinal))
                return;
            if (!index.TryGetValue(key, out var method))
            {
                caller.Gaps.Add("unresolved_call");
                return;
            }
            var flags = method.Def.Attributes;
            if (method.Type.HasFlag(TypeAttributes.Interface))
            {
                caller.Gaps.Add("interface_dispatch");
                return;
            }
            bool instance = !flags.HasFlag(MethodAttributes.Static);
            if (key.Name == ".cctor" || opcode == "newobj" && key.Name != ".ctor"
                || opcode == "callvirt" && (!instance || key.Name == ".ctor")
                || flags.HasFlag(MethodAttributes.Abstract))
            {
                caller.Gaps.Add("unsupported_call");
                return;
            }
            var access = flags & MethodAttributes.MemberAccessMask;
            bool sameAssembly = key.Assembly == Id;
            bool sameType = sameAssembly && key.Owner == caller.Id.Owner;
            if ((!sameType && !method.Visible && (!sameAssembly || key.Owner.Contains('+')))
                || !(sameType || access == MethodAttributes.Public
                     || sameAssembly && access is MethodAttributes.Assembly or MethodAttributes.FamORAssem))
            {
                caller.Gaps.Add("access_unverified");
                return;
            }
            if (opcode == "callvirt" && flags.HasFlag(MethodAttributes.Virtual)
                && !flags.HasFlag(MethodAttributes.Final) && !method.Type.HasFlag(TypeAttributes.Sealed))
            {
                caller.Gaps.Add("virtual_dispatch");
                return;
            }
            caller.Calls.Add(new Edge(key.Assembly, key.Owner, key.Name, key.Signature, offset, opcode));
        }

        public void Analyze(Dictionary<Key, Method> index, ref int remaining, ref int bytes)
        {
            foreach (var method in methods.Values)
            {
                if (moduleInitializer || initializers.Contains(method.Id.Owner)) method.Gaps.Add("class_initialization");
                var def = method.Def;
                if (def.RelativeVirtualAddress == 0 || def.Attributes.HasFlag(MethodAttributes.PinvokeImpl)
                    || (def.ImplAttributes & MethodImplAttributes.CodeTypeMask) != MethodImplAttributes.IL)
                {
                    Check(method.Token != entry);
                    method.Gaps.Add("missing_body");
                    continue;
                }
                var body = pe.GetMethodBody(def.RelativeVirtualAddress);
                if (body.ExceptionRegions.Length > 0) method.Gaps.Add("exception_handler");
                int size = body.GetILReader().Length;
                Check(size > 0 && size <= MiB && size <= bytes);
                bytes -= size;
                var code = body.GetILBytes() ?? throw new InvalidDataException();
                foreach (var instruction in Decode(code))
                {
                    var (offset, op, operand) = instruction;
                    switch (op.Name)
                    {
                        case "call":
                        case "newobj":
                        case "callvirt":
                            Check(--remaining >= 0);
                            Resolve(method, index, operand, offset, op.Name);
                            break;
                        case "ldsfld":
                        case "ldsflda":
                        case "stsfld":
                            // A static field can trigger a type initializer even
                            // when no ordinary call names its declaring type.
                            method.Gaps.Add("class_initialization");
                            break;
                        case "calli":
                        case "ldftn":
                        case "ldvirtftn":
                            method.Gaps.Add("indirect_call");
                            break;
                        case "jmp":
                        case "constrained.":
                            method.Gaps.Add("unsupported_il");
                            break;
                    }
                }
            }
        }

        public object Export() => new {
            id = Id, sha256 = hash, mvid = mvid.ToString("D"), entry, methods = methods.Values.Select(m => m.Export())
        };
        public void Dispose() => pe.Dispose();
    }

    // Only the toolchain's opcode table is reflected. Target code remains raw data.
    static readonly Dictionary<ushort, OpCode> Ops = typeof(OpCodes)
        .GetFields(BindingFlags.Static | BindingFlags.Public)
        .Select(field => (OpCode)field.GetValue(null)!)
        .Where(op => op.OpCodeType != OpCodeType.Nternal)
        .ToDictionary(op => unchecked((ushort)op.Value));

    readonly record struct Instruction(int Offset, OpCode Op, int Operand);

    static int Number(byte[] bytes, int pos) => BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(pos, 4));

    static IEnumerable<Instruction> Decode(byte[] code)
    {
        Check(code.Length > 0 && code.Length <= MiB);
        var instructions = new Dictionary<int, (Instruction Value, List<int> Next)>();
        int pos = 0;
        while (pos < code.Length)
        {
            int offset = pos;
            int value = code[pos++];
            if (value == 0xfe) value = 0xfe00 + code[pos++];
            Check(Ops.TryGetValue((ushort)value, out var op));
            int width = op.OperandType switch {
                OperandType.InlineNone => 0,
                OperandType.ShortInlineBrTarget or OperandType.ShortInlineI or OperandType.ShortInlineVar => 1,
                OperandType.InlineVar => 2,
                OperandType.InlineI8 or OperandType.InlineR => 8,
                OperandType.InlineSwitch => checked(4 + 4 * Number(code, pos)),
                OperandType.InlineBrTarget or OperandType.InlineField or OperandType.InlineI
                    or OperandType.InlineMethod or OperandType.InlineSig or OperandType.InlineString
                    or OperandType.InlineTok or OperandType.InlineType or OperandType.ShortInlineR => 4,
                _ => throw new InvalidDataException()
            };
            Check(width >= 0 && width <= code.Length - pos);
            int next = pos + width;
            var targets = new List<int>();
            if (op.OperandType == OperandType.InlineSwitch)
            {
                Check(width >= 4);
                for (int p = pos + 4; p < next; p += 4) targets.Add(checked(next + Number(code, p)));
            }
            if (op.OperandType == OperandType.InlineBrTarget) targets.Add(checked(next + Number(code, pos)));
            if (op.OperandType == OperandType.ShortInlineBrTarget) targets.Add(next + unchecked((sbyte)code[pos]));
            if (op.FlowControl is not (FlowControl.Branch or FlowControl.Throw or FlowControl.Return)
                && op.Name != "jmp") targets.Add(next);
            var ins = new Instruction(offset, op, width == 4 ? Number(code, pos) : 0);
            Check(instructions.Count < 100000);
            instructions.Add(offset, (ins, targets));
            pos = next;
        }
        foreach (var item in instructions.Values) Check(item.Next.All(instructions.ContainsKey));
        var queue = new Stack<int>();
        var seen = new HashSet<int>();
        queue.Push(0);
        while (queue.TryPop(out int offset))
            if (seen.Add(offset))
                foreach (int next in instructions[offset].Next) queue.Push(next);
        foreach (var offset in seen.Order()) yield return instructions[offset].Value;
    }

    static int Main(string[] args)
    {
        var images = new List<Image>();
        try
        {
            Check(args.Length is >= 4 and <= 67 && args[1].Length <= 136 && Target.IsMatch(args[1]));
            byte[] assets = Read(args[0], 16 * MiB);
            string target = args[1];
            using (var json = JsonDocument.Parse(assets))
            {
                var targets = json.RootElement.GetProperty("targets");
                Check(targets.GetProperty(target).ValueKind == JsonValueKind.Object);
            }
            var index = new Dictionary<Key, Method>();
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var ids = new HashSet<Guid>();
            int remaining = 128 * MiB;
            for (int i = 2; i < args.Length; i++)
            {
                Check(Path.GetExtension(args[i]).Equals(".dll", StringComparison.OrdinalIgnoreCase));
                byte[] raw = Read(args[i], Math.Min(remaining, 32 * MiB));
                remaining -= raw.Length;
                var image = new Image(raw, i == 2 ? target.Split('/')[0] : null, index);
                images.Add(image);
                Check(names.Add(image.Id.Split(',')[0]) && ids.Add(image.Mvid));
            }
            int budget = 100000, bytes = 32 * MiB;
            foreach (var image in images) image.Analyze(index, ref budget, ref bytes);
            // A fixed-capacity buffer prevents duplicated signatures in the
            // capture from expanding an apparently small input without bound.
            byte[] output = new byte[16 * MiB];
            using var buffer = new MemoryStream(output, true);
            JsonSerializer.Serialize(buffer, new {
                format = "depreach.dotnet.il", schema_version = images[0].EntrySchema, input_sha256 = Digest(assets),
                target, assemblies = images.Select(image => image.Export())
            });
            Check(buffer.Position < 16 * MiB);
            using var stream = Console.OpenStandardOutput();
            stream.Write(output, 0, (int)buffer.Position);
            stream.WriteByte(10);
            return 0;
        }
        catch (Exception)
        {
            Console.Error.WriteLine("Cannot bind the selected .NET target and assemblies. Check the build and capture limits.");
            return 1;
        }
        finally
        {
            foreach (var image in images) image.Dispose();
        }
    }
}
