// vmp-fusion `peel`: identify and take off the layers of a file - native programs (packers, protectors: the
// emulated loader of unpack.py / winproc.py), .NET assemblies, Java classes and jars, Android packages, frozen Python
// programs, scripts, archives - vmp-fusion's own tool (src/py/vmpfuse/peel.py and src/py/vmpfuse/layers/). It
// replaces the call to the external Disrobe this command used to make.
//
//   vmpfuse-vtil peel identify <file> [--json]
//   vmpfuse-vtil peel unpack <file> [--out <path>]
//   vmpfuse-vtil peel auto <file> [--out <dir>] [--max-layers n]
//   vmpfuse-vtil peel --where                    the Python and the script that run it
//
// It runs `<python> vmpfuse.py peel <arguments>`: python is %VMPFUSE_PYTHON%, else the source tree's
// .venv\Scripts\python.exe (unicorn, triton-library); vmpfuse.py is the source tree's.
#include "process.hpp"

#include <cstdio>
#include <cstdlib>

namespace vmpfuse
{
	namespace fs = std::filesystem;
	using namespace proc;

	static fs::path source_tree()
	{
		if ( *VMPFUSE_SOURCE_DIR && fs::exists( fs::path( VMPFUSE_SOURCE_DIR ) / "vmpfuse.py" ) )
			return VMPFUSE_SOURCE_DIR;
		// dist\ and build\ are one level below the source tree
		if ( fs::path d = self_dir(); !d.empty() && fs::exists( d.parent_path() / "vmpfuse.py" ) )
			return d.parent_path();
		return {};
	}

	int peel_main( int argc, const char** argv )
	{
		fs::path root = source_tree();
		fs::path python;
		if ( const char* env = std::getenv( "VMPFUSE_PYTHON" ); env && *env ) python = env;
		else if ( !root.empty() ) python = root / ".venv" / "Scripts" / "python.exe";
		fs::path script = root.empty() ? fs::path() : root / "vmpfuse.py";

		if ( argc >= 2 && std::string( argv[ 1 ] ) == "--where" )
		{
			std::printf( "python: %s\nscript: %s\n", python.string().c_str(), script.string().c_str() );
			return fs::exists( python ) && fs::exists( script ) ? 0 : 1;
		}
		if ( argc < 2 )
		{
			std::fprintf( stderr,
						  "usage: vmpfuse-vtil peel identify <file> [--json]\n"
						  "       vmpfuse-vtil peel unpack <file> [--out path]\n"
						  "       vmpfuse-vtil peel auto <file> [--out dir] [--max-layers n]\n"
						  "       vmpfuse-vtil peel --where\n" );
			return 2;
		}
		if ( !fs::exists( python ) || !fs::exists( script ) )
		{
			std::fprintf( stderr, "peel: no Python environment (%s) or vmpfuse.py (%s): set VMPFUSE_PYTHON, or create "
						  "the source tree's .venv\n", python.string().c_str(), script.string().c_str() );
			return 127;
		}
		std::vector<std::wstring> args = { L"-I", script.wstring(), L"peel" };
		for ( int i = 1; i < argc; i++ ) args.push_back( widen( argv[ i ] ) );
		run_result r = run( python, args );
		if ( !r.started )
		{
			std::fprintf( stderr, "peel: cannot start %s (error %lu)\n", python.string().c_str(), r.error );
			return 126;
		}
		return ( int ) r.code;
	}
}
