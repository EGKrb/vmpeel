// vmp-fusion `mog`: MogVMP (eversinc33/MogVMP, remill / LLVM) behind the same interface as `novmp`.
//
//   vmpfuse-vtil mog <image> [-vms rva...] [-out dir] [-json file] [-timeout seconds] [--mog exe]
//                            [-- <MogVMP options: --continue va,... --args n --imagebase va --save-intermediate-steps>]
//   vmpfuse-vtil mog --where
//
// MogVMP is a separate executable (vmpfuse-mog.exe, built by build.ps1 -Target mog: remill and LLVM 17 do not mix
// with VTIL's MSVC build). This command gives it what `novmp` takes:
//  - the VM entries are the shared discovery (scan_cmd.cpp) unless -vms lists their RVAs, as for `novmp`;
//  - MogVMP starts where native code enters the VM (it infers the arguments from the `call` to that address): for
//    a function turned into `jmp vmenter`, the jmp; for a `call vmenter`, the VMENTER. -vms takes `novmp`'s VMENTER
//    rva (mapped back to its jmp) or that start rva directly;
//  - MogVMP wants a VA: --vmenter <image base + start rva>, the image base being MogVMP's --imagebase when given;
//  - one run per VM: <out>\<rva>.ll (LLVM IR) and <out>\<rva>.mog.log (MogVMP's output); default out: vms\ next to
//    the image, as `novmp`; MogVMP runs in that directory, and with --save-intermediate-steps in <out>\<rva>.steps\;
//  - -json <file>: the same summary as `novmp -json` ({"engine":"mog", "vms":[...]}), for the vmpfuse driver.
// MogVMP handles VMProtect 3.0 - 3.5, x86 (PE32) only. On a 3.6 - 3.11 VM it stops before the VMEXIT yet writes a
// partially devirtualized IR and exits with 0 ("[!] Failed to recover a complete trace to VMEXIT"): such a run is
// reported as failed with "partial":true, so that the vmpfuse driver moves on to the dynamic engine.
//
// vmpfuse-mog.exe is looked for in this order: --mog <exe>, %VMPFUSE_MOG%, next to vmpfuse-vtil.exe, build-mog\ beside
// it, build-mog\ in the source tree, then the PATH. remill's semantics (semantics\x86*.bc) must sit next to it, as
// build.ps1 puts them in dist\.
#include "process.hpp"
#include "pe_view.hpp"
#include "vmenter.hpp"

#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>

namespace vmpfuse
{
	namespace fs = std::filesystem;
	using namespace proc;

	static std::optional<fs::path> find_mog( const std::string& explicit_path, std::string& how )
	{
		std::vector<std::pair<fs::path, const char*>> candidates;
		if ( fs::path d = self_dir(); !d.empty() )
		{
			candidates.push_back( { d / "vmpfuse-mog.exe", "next to vmpfuse-vtil" } );
			// dist\ and build\ are one level below the source tree
			candidates.push_back( { d.parent_path() / "build-mog" / "vmpfuse-mog.exe", "build-mog" } );
		}
		if ( *VMPFUSE_SOURCE_DIR )
			candidates.push_back( { fs::path( VMPFUSE_SOURCE_DIR ) / "build-mog" / "vmpfuse-mog.exe", "build-mog (source tree)" } );
		return find_tool( explicit_path, "--mog", "VMPFUSE_MOG", candidates, L"vmpfuse-mog.exe", how );
	}

	static int mog_usage()
	{
		std::fprintf( stderr,
					  "usage: vmpfuse-vtil mog <image> [-vms rva...] [-out dir] [-json file] [-timeout seconds] [--mog exe]\n"
					  "                            [-- <MogVMP options>]\n"
					  "       vmpfuse-vtil mog --where\n"
					  "  MogVMP options (passed through): --continue <va,...> --args <n> --imagebase <va> --save-intermediate-steps\n"
					  "  -vms: VMENTER rvas as `scan`/`novmp` give them, or MogVMP start rvas (the function's jmp to the VM)\n"
					  "  e.g. vmpfuse-vtil mog target.vmp.exe -vms 869bb -- --continue 0x4312d7,0x41F618\n"
					  "MogVMP: VMProtect 3.0 - 3.5, x86 (PE32) images.\n" );
		return 2;
	}

	struct mog_result
	{
		uint32_t rva = 0;       // the VMENTER (push imm32; call), as `novmp` reports it
		uint32_t start_rva = 0; // where MogVMP starts (--vmenter): the jmp to the VMENTER, or the VMENTER
		uint64_t va = 0;        // image base + start_rva
		bool ok = false;
		std::string error, ir, log;
		int64_t handlers = -1;
		bool partial = false; // MogVMP gave up before the VMEXIT and still wrote an IR (exit code 0)
		std::string family;   // from the VMENTER parser
	};

	// What MogVMP's log says: the handler count ("[*] Lifted N handlers") and its last line, for the error.
	static void read_log( const fs::path& log, mog_result& r, std::string& last_line )
	{
		std::ifstream f( log );
		std::string line;
		while ( std::getline( f, line ) )
		{
			if ( !line.empty() && line.back() == '\r' ) line.pop_back();
			if ( line.empty() ) continue;
			last_line = line;
			long long n;
			if ( std::sscanf( line.c_str(), "[*] Lifted %lld handlers", &n ) == 1 ) r.handlers = n;
			if ( line.find( "Failed to recover a complete trace to VMEXIT" ) != std::string::npos ) r.partial = true;
		}
	}

	int mog_main( int argc, const char** argv )
	{
		std::string explicit_path, json_path;
		fs::path out_dir;
		std::vector<uint32_t> target_vms;
		std::vector<std::string> passthrough;
		DWORD timeout_ms = 0;
		bool where = false;
		const char* image = nullptr;

		for ( int i = 1; i < argc; )
		{
			std::string a = argv[ i ];
			if ( a == "--where" ) { where = true; i++; }
			else if ( a == "--mog" && i + 1 < argc ) { explicit_path = argv[ i + 1 ]; i += 2; }
			else if ( a == "-out" && i + 1 < argc ) { out_dir = argv[ i + 1 ]; i += 2; }
			else if ( a == "-json" && i + 1 < argc ) { json_path = argv[ i + 1 ]; i += 2; }
			else if ( a == "-timeout" && i + 1 < argc ) { timeout_ms = DWORD( std::strtoul( argv[ i + 1 ], nullptr, 10 ) * 1000 ); i += 2; }
			else if ( a == "-vms" )
			{
				while ( ++i < argc && argv[ i ][ 0 ] != '-' )
					target_vms.push_back( std::strtoul( argv[ i ], nullptr, 16 ) );
			}
			else if ( a == "--" )
			{
				for ( i++; i < argc; i++ ) passthrough.push_back( argv[ i ] );
			}
			else if ( !image && a[ 0 ] != '-' ) { image = argv[ i ]; i++; }
			else
			{
				std::fprintf( stderr, "mog: unknown parameter %s\n", a.c_str() );
				return mog_usage();
			}
		}

		std::string how;
		auto exe = find_mog( explicit_path, how );
		if ( where )
		{
			if ( exe ) std::printf( "%s (%s)\n", exe->string().c_str(), how.c_str() );
			else std::printf( "vmpfuse-mog.exe: not found (%s)\n", how.c_str() );
			return exe ? 0 : 1;
		}
		if ( !image ) return mog_usage();
		for ( auto& p : passthrough )
			if ( p == "--vmenter" )
			{
				std::fprintf( stderr, "mog: give the VM entries with -vms <rva...>, not --vmenter\n" );
				return 2;
			}
		if ( !exe )
		{
			std::fprintf( stderr, "mog: vmpfuse-mog.exe not found (%s). Build it with build.ps1 -Target mog.\n", how.c_str() );
			return 127;
		}

		pe_view pe( pe_view::read_file( image ) );
		if ( pe.pe64 )
		{
			std::fprintf( stderr, "mog: %s is a PE32+ (x64) image; MogVMP lifts x86 (PE32) images only, use `novmp`.\n", image );
			return 2;
		}

		// the VA MogVMP wants: its own --imagebase when given, the PE's image base otherwise
		uint64_t base = pe.image_base;
		for ( size_t k = 0; k + 1 < passthrough.size(); k++ )
			if ( passthrough[ k ] == "--imagebase" ) base = std::strtoull( passthrough[ k + 1 ].c_str(), nullptr, 0 );

		// MogVMP starts where the native code enters the VM: it looks for the `call <start>` to infer the arguments,
		// then follows the push imm32; call of the VMENTER prelude. For a function whose body became `jmp vmenter`
		// that is the jmp's address (MogVMP's own examples: --vmenter 0x0040C890 is such a jmp); for a `call vmenter`
		// inside native code, the VMENTER itself.
		const auto entries = discover_vm_entries( pe );
		std::vector<std::pair<uint32_t, uint32_t>> targets; // (VMENTER rva as `novmp` names it, MogVMP's start rva)
		if ( target_vms.empty() )
		{
			for ( auto& e : entries )
			{
				targets.push_back( { e.vmenter_rva, e.mid_routine ? e.site_rva : e.vmenter_rva } );
				std::printf( "Discovered vmenter at %s\n", hex( pe.image_base + e.site_rva ).c_str() );
			}
		}
		for ( uint32_t rva : target_vms )
		{
			// -vms takes either `novmp`'s VMENTER rva (mapped back to its jmp) or MogVMP's start rva (kept as is)
			auto it = std::find_if( entries.begin(), entries.end(), [ & ] ( auto& e ) { return e.mid_routine && e.vmenter_rva == rva; } );
			if ( it != entries.end() ) targets.push_back( { rva, it->site_rva } );
			else
			{
				auto site = std::find_if( entries.begin(), entries.end(), [ & ] ( auto& e ) { return e.mid_routine && e.site_rva == rva; } );
				targets.push_back( { site != entries.end() ? site->vmenter_rva : rva, rva } );
			}
		}
		if ( targets.empty() )
		{
			std::fprintf( stderr, "mog: no VM entry found (VMProtect 3.0 - 3.5 pattern); pass -vms <rva...>\n" );
			if ( !json_path.empty() ) std::ofstream( json_path ) << "{\"engine\":\"mog\",\"arch\":\"x86\",\"vms\":[]}\n";
			return 3;
		}

		// absolute paths: MogVMP runs in the output directory
		const fs::path image_abs = fs::absolute( image );
		if ( out_dir.empty() ) out_dir = image_abs.parent_path() / "vms";
		fs::create_directories( out_dir );
		out_dir = fs::absolute( out_dir );
		const bool save_steps = std::find( passthrough.begin(), passthrough.end(), "--save-intermediate-steps" ) != passthrough.end();
		std::printf( "MogVMP: %s (%s)\n", exe->string().c_str(), how.c_str() );

		std::vector<mog_result> results;
		for ( auto [vmenter_rva, start_rva] : targets )
		{
			mog_result r;
			r.rva = vmenter_rva;
			r.start_rva = start_rva;
			r.va = base + start_rva;
			r.family = parse_vmenter_any( pe, vmenter_rva ).family;
			char name[ 32 ];
			std::snprintf( name, sizeof( name ), "%08x", vmenter_rva ); // named as `novmp` names its .vtil
			fs::path ir = out_dir / ( std::string( name ) + ".ll" );
			fs::path log = out_dir / ( std::string( name ) + ".mog.log" );
			std::error_code ec;
			fs::remove( ir, ec ); // a stale .ll must not pass for this run's output

			// MogVMP writes its --save-intermediate-steps files (out.*.ll) in its working directory: one per VM
			fs::path cwd = out_dir;
			if ( save_steps )
			{
				cwd = out_dir / ( std::string( name ) + ".steps" );
				fs::create_directories( cwd );
			}

			std::vector<std::wstring> args = { L"--vmenter", widen( hex( r.va ) ) };
			for ( auto& p : passthrough ) args.push_back( widen( p ) );
			args.push_back( image_abs.wstring() );
			args.push_back( ir.wstring() );

			std::printf( "Lifting virtual-machine at rva %s (MogVMP --vmenter %s) ...\n", hex( r.rva ).c_str(), hex( r.va ).c_str() );
			std::fflush( stdout );
			run_result rr = run( *exe, args, log, timeout_ms, cwd );
			r.log = log.string();

			std::string last;
			if ( rr.started ) read_log( log, r, last );
			if ( !rr.started )
				r.error = "cannot start vmpfuse-mog.exe (error " + std::to_string( rr.error ) + ")";
			else if ( rr.timed_out )
				r.error = "timed out after " + std::to_string( timeout_ms / 1000 ) + " s";
			else if ( rr.code != 0 )
			{
				std::ostringstream m;
				m << "MogVMP exited with code " << ( int ) rr.code;
				if ( !last.empty() ) m << ": " << last;
				r.error = m.str();
			}
			else if ( !is_file( ir ) )
				r.error = "MogVMP wrote no IR";
			else if ( r.partial )
			{
				r.ir = ir.string();
				r.error = "MogVMP did not reach the VMEXIT: partial IR only";
			}
			else
			{
				r.ok = true;
				r.ir = ir.string();
			}

			if ( r.ok )
				std::printf( "  ok: %s (%lld handlers)\n", r.ir.c_str(), ( long long ) r.handlers );
			else
				std::printf( "  failed: %s (log %s)\n", r.error.c_str(), r.log.c_str() );
			results.push_back( r );
		}

		if ( !json_path.empty() )
		{
			std::ofstream js( json_path );
			js << "{\"engine\":\"mog\",\"arch\":\"x86\",\"image_base\":\"" << hex( base ) << "\",\"vms\":[";
			for ( size_t i = 0; i < results.size(); i++ )
			{
				auto& r = results[ i ];
				js << ( i ? "," : "" ) << "{\"vmenter_rva\":\"" << hex( r.rva ) << "\",\"start_rva\":\"" << hex( r.start_rva )
				   << "\",\"start_va\":\"" << hex( r.va )
				   << "\",\"ok\":" << ( r.ok ? "true" : "false" ) << ",\"family\":" << json_str( r.family );
				if ( r.partial ) js << ",\"partial\":true";
				if ( !r.error.empty() ) js << ",\"error\":" << json_str( r.error );
				if ( !r.ir.empty() ) js << ",\"ir\":" << json_str( r.ir );
				js << ",\"log\":" << json_str( r.log );
				if ( r.handlers >= 0 ) js << ",\"handlers\":" << r.handlers;
				js << "}";
			}
			js << "]}\n";
		}

		size_t failed = std::count_if( results.begin(), results.end(), [ ] ( auto& r ) { return !r.ok; } );
		return failed == results.size() ? 1 : 0;
	}
}
