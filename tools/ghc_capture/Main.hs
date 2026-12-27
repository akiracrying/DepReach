-- Build with GHC 9.10.3 and -package ghc. Use only independently trusted
-- -O0 -fwrite-if-simplified-core interfaces from a single build.
module Main (main) where

import Control.Exception (SomeException, evaluate, try)
import Control.Monad (unless)
import Data.Char (isAsciiLower, isAsciiUpper, isDigit)
import Data.List (intercalate, sortOn)
import qualified Data.Map.Strict as Map
import qualified Data.Set as Set
import GHC (getSessionDynFlags, moduleNameString, runGhc)
import GHC.Driver.Session (targetProfile)
import GHC.Iface.Binary
import GHC.Iface.Syntax
import GHC.Settings.Config (cProjectVersion)
import GHC.Types.Basic (PromotionFlag (NotPromoted), TupleSort (BoxedTuple))
import GHC.Types.Literal (LitNumType (LitNumInt), Literal (LitNumber))
import GHC.Types.Name
import GHC.Types.Name.Cache (initNameCache)
import GHC.Types.SourceFile (HscSource (HsSrcFile))
import GHC.Unit.Module.ModIface
import GHC.Unit.Types
import System.Directory (getFileSize)
import System.Environment (getArgs)
import System.Exit (die)
import System.Info (arch, os)

type Symbol = (String, String, String)
data Body = Direct Symbol Int | Pure | Gap String
data Binding = Binding String Int Body
data Capture = Capture String String String Bool [Binding]

symbol :: Name -> Symbol
symbol name = (unitString (moduleUnit owner), moduleNameString (moduleName owner),
               occNameString (nameOccName name))
  where owner = nameModule name

ordinary :: Char -> Bool
ordinary c = isAsciiLower c || isAsciiUpper c || isDigit c

valid :: Symbol -> Bool
valid (unit@(start:_), modul, name@(initial:_)) =
    length unit <= 256 && ordinary start
    && all (\c -> ordinary c || c `elem` "._+-") unit
    && length modul <= 192 && validModule modul
    && length name <= 128 && isAsciiLower initial
    && all (\c -> ordinary c || c `elem` "_'") name
  where
    validModule (c:cs) | isAsciiUpper c = case dropWhile (\x -> ordinary x || x == '_') cs of
      [] -> True
      '.':rest -> validModule rest
      _ -> False
    validModule _ = False
valid _ = False

-- Distinguish IO () from an arbitrary result that happens to contain a call.
tyCon :: String -> IfaceTyCon -> Bool
tyCon name tc = symbol (ifaceTyConName tc) == ("ghc-prim", "GHC.Types", name)

isInt :: IfaceType -> Bool
isInt (IfaceTyConApp tc IA_Nil) = tyCon "Int" tc
isInt _ = False

isUnit :: IfaceType -> Bool
isUnit (IfaceTupleTy BoxedTuple NotPromoted IA_Nil) = True
isUnit _ = False

signature :: Int -> IfaceType -> Bool
signature 0 (IfaceTyConApp tc (IA_Arg a Required IA_Nil)) = tyCon "IO" tc && isUnit a
signature n (IfaceFunTy FTF_T_T _ arg result) =
    n > 0 && isInt arg && signature (n-1) result
signature _ _ = False

-- Capture only the head of a direct application. Never descend into an
-- argument, a branch, a cast, a local function or a deferred computation.
application :: [IfLclName] -> IfaceExpr -> Body
application params = collect 0 []
  where
    collect :: Int -> [IfaceExpr] -> IfaceExpr -> Body
    collect n _ _ | n > 64 = Gap "unsupported_body"
    collect n args (IfaceApp fun arg) = collect (n+1) (arg:args) fun
    collect _ args (IfaceExt name) = decide (symbol name) args
    collect _ _ IfaceCase{} = Gap "control_flow"
    collect _ _ IfaceECase{} = Gap "control_flow"
    collect _ _ IfaceLet{} = Gap "deferred_argument"
    collect _ _ IfaceLcl{} = Gap "higher_order"
    collect _ _ _ = Gap "unsupported_body"

    decide ("ghc-internal","GHC.Internal.Base","pure")
           [IfaceType (IfaceTyConApp tc IA_Nil), IfaceExt dict, IfaceType unit, IfaceExt value]
      | tyCon "IO" tc && isUnit unit
        && symbol dict == ("ghc-internal","GHC.Internal.Base","$fApplicativeIO")
        && symbol value == ("ghc-prim","GHC.Tuple","()") = Pure
    decide target args
      | null args || any reference args = Gap "higher_order"
      | valid target && all atom args = Direct target (length args)
      | any deferred args = Gap "deferred_argument"
      | otherwise = Gap "unsupported_body"

    -- Generated dictionary arguments are not user functions.
    reference (IfaceExt name) = valid (symbol name)
    reference IfaceLam{} = True
    reference _ = False
    deferred arg@IfaceApp{} = not (atom arg)
    deferred IfaceLet{} = True
    deferred _ = False
    atom (IfaceLcl name) = name `elem` params
    atom (IfaceApp (IfaceExt con) (IfaceLit (LitNumber LitNumInt _))) =
        symbol con == ("ghc-prim","GHC.Types","I#")
    atom _ = False

-- Unsupported signatures are opaque even when they are reviewed targets.
binding :: Maybe IfaceType -> Name -> IfaceMaybeRhs -> Binding
binding sig name rhs = case rhs of
    IfRhs expr -> lambdas True [] expr
    IfUseUnfoldingRhs -> Binding key 0 opaque
  where
    (_,_,key) = symbol name
    opaque = Gap "unsupported_binding"
    lambdas ok params (IfaceLam (IfaceIdBndr (_,arg,t),_) body) =
        lambdas (ok && isInt t) (arg:params) body
    lambdas _ params (IfaceLam _ body) = lambdas False params body
    lambdas ok params body =
        let n = length params
            supported = ok && n <= 64 && maybe False (signature n) sig
        in Binding key n (if supported then application params body else opaque)

wrapper :: Name -> IfaceMaybeRhs -> Bool
wrapper entry (IfRhs (IfaceApp (IfaceApp (IfaceExt runner) (IfaceType _)) (IfaceExt ref))) =
    symbol runner == ("ghc-internal","GHC.Internal.TopHandler","runMainIO") && ref == entry
wrapper _ _ = False

unique :: Ord a => [a] -> Bool
unique xs = length xs == Set.size (Set.fromList xs)

capture :: Bool -> ModIface -> IO Capture
capture first iface = do
    let owner = mi_module iface
        unit = unitString (moduleUnit owner)
        modul = moduleNameString (moduleName owner)
        decls = Map.fromList [(name, sig) | (_,IfaceId name sig IfVanillaId _) <- mi_decls iface]
        flatten (IfaceNonRec name rhs) = [(name,rhs)]
        flatten (IfaceRec pairs) = pairs
    unless (mi_hsc_src iface == HsSrcFile && not (mi_used_th iface)
            && mi_sig_of iface == Nothing && valid (unit,modul,"main")) invalid
    core <- maybe invalid pure (mi_extra_decls iface)
    let globals = [(name,rhs) | (IfGblTopBndr name,rhs) <- concatMap flatten core]
        wrappers = [rhs | (name,rhs) <- globals, symbol name == ("main",":Main","main")]
        entries = [name | (name,_) <- globals, symbol name == (unit,"Main","main")]
        functions = [binding (Map.lookup name decls) name rhs | (name,rhs) <- globals,
                       nameModule name == owner, valid (symbol name)]
        names = [name | Binding name _ _ <- functions]
    case (first,wrappers,entries) of
      (True,[rhs],[entry]) | modul == "Main" && wrapper entry rhs -> pure ()
      (False,[],_) -> pure ()
      _ -> invalid
    unless (not (null names) && unique names && all (\(Binding _ n _) -> n <= 64) functions) invalid
    pure (Capture unit modul (show (mi_src_hash iface)) first (sortOn (\(Binding key _ _) -> key) functions))

invalid :: IO a
invalid = fail "Unsupported GHC interface"

-- Values passed to show here are restricted to ASCII identifiers, platform
-- names and hexadecimal fingerprints. No Core text or source paths are emitted.
bodyJson :: Body -> String
bodyJson Pure = "{\"kind\":\"pure\"}"
bodyJson (Gap reason) = "{\"kind\":\"gap\",\"reason\":" ++ show reason ++ "}"
bodyJson (Direct (unit,modul,name) n) =
    "{\"kind\":\"call\",\"unit_id\":" ++ show unit ++ ",\"module\":" ++ show modul
    ++ ",\"name\":" ++ show name ++ ",\"arguments\":" ++ show n ++ "}"

functionJson :: Binding -> String
functionJson (Binding key arity body) =
    "{\"name\":" ++ show key ++ ",\"arity\":" ++ show arity ++ ",\"body\":" ++ bodyJson body ++ "}"

moduleJson :: Capture -> String
moduleJson (Capture unit modul fingerprint entry functions) =
    "{\"unit_id\":" ++ show unit ++ ",\"module\":" ++ show modul
    ++ ",\"source_fingerprint\":" ++ show fingerprint ++ ",\"entry\":" ++ (if entry then "true" else "false")
    ++ ",\"functions\":[" ++ intercalate "," (map functionJson functions) ++ "]}"

produce :: FilePath -> [FilePath] -> IO String
produce lib files = do
    unless (cProjectVersion == "9.10.3" && length files <= 256) invalid
    sizes <- mapM getFileSize files
    unless (all (\n -> n > 0 && n <= 32*1024*1024) sizes && sum sizes <= 128*1024*1024) invalid
    profile <- runGhc (Just lib) $ targetProfile <$> getSessionDynFlags
    cache <- initNameCache 'z' []
    modules <- sequence [readBinIface profile cache CheckHiWay QuietBinIFace file >>= capture first
                         | (first,file) <- zip (True:repeat False) files]
    unless (unique [(u,m) | Capture u m _ _ _ <- modules]
            && sum [length fs | Capture _ _ _ _ fs <- modules] <= 20000) invalid
    let platform = if os == "mingw32" then "windows" else os
        ordered = sortOn (\(Capture u m _ first _) -> (not first,u,m)) modules
        result = "{\"format\":\"depreach.haskell.calls\",\"schema_version\":1,\"compiler_id\":\"ghc-9.10.3\""
                 ++ ",\"os\":" ++ show platform ++ ",\"arch\":" ++ show arch
                 ++ ",\"modules\":[" ++ intercalate "," (map moduleJson ordered) ++ "]}"
    _ <- evaluate (length result)
    pure result

main :: IO ()
main = do
    args <- getArgs
    let usage = "Usage: ghc-capture GHC_LIBDIR MAIN.hi [LIBRARY.hi ...]"
    case args of
      ["--help"] -> putStrLn usage
      lib:files@(_:_) -> do
        result <- try (produce lib files) :: IO (Either SomeException String)
        either (const (die "Could not capture trusted GHC 9.10.3 interfaces with simplified Core.")) putStrLn result
      _ -> die usage
