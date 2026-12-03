// vmp-fusion: the VTIL engines (NoVmp, thresh) in one executable.
//
//   vmpfuse-vtil scan   <image> [-json]          VM entries (NoVmp's discovery) and their VMProtect family
//   vmpfuse-vtil vmenter <image> [-vms] [-json]  the layout of each VM entry, VMProtect 3.0 - 3.11 (vmenter.cpp)
//   vmpfuse-vtil novmp  <image> [options]        NoVmp: VMProtect 3.0 - 3.5 -> VTIL (x64 here, x86 in vmpfuse-vtil32)
//   vmpfuse-vtil thresh <image> --rva <hex> ...  thresh: x64 function + its VM -> reduced VTIL      (x64 build)
//   vmpfuse-vtil reduce <in.vtil> [--image pe]   thresh's reduction passes on any VTIL routine     (x64 build)
//   vmpfuse-vtil dump   <file.vtil> [...]        VTIL routines as text
//   vmpfuse-vtil mog    <image> [options]        MogVMP (VMProtect 3.0 - 3.5, x86 -> LLVM IR) via vmpfuse-mog.exe
//   vmpfuse-vtil peel identify|unpack|auto ...   packers and protectors (vmp-fusion's src/py/vmpfuse/peel.py)
#include <cstdio>
#include <cstring>
#include <exception>
#include <string>

namespace vmpfuse
{
	int scan_main( int argc, const char** argv );
	int vmenter_main( int argc, const char** argv );
	int novmp_main( int argc, const char** argv );
	int dump_main( int argc, const char** argv );
	int peel_main( int argc, const char** argv );
	int mog_main( int argc, const char** argv );
#ifdef VMPFUSE_THRESH
	int thresh_main( int argc, const char** argv );
	int reduce_main( int argc, const char** argv );
#endif
}

static int usage( const char* self )
{
	std::fprintf( stderr,
				  "vmp-fusion VTIL engines (%s build)\n"
				  "  %s scan   <image> [-json]\n"
				  "  %s novmp  <image> [-vms rva...] [-vipbase hex] [-base hex] [-noopt] [-opt:constant] [-out dir] [-json file]%s\n"
#ifdef VMPFUSE_THRESH
				  "  %s thresh <image> (--rva hex | --va hex | --pdb file --fn name) [--size hex] [--out f.vtil] [--json f] [--max-iter n] [--verbose] [--dump]\n"
				  "  %s reduce <in.vtil> [--image pe] [--out f.vtil] [--dump] [--json]\n"
#endif
				  "  %s dump   <file.vtil> [...]\n"
				  "  %s mog    <image> [-vms rva...] [-out dir] [-json file] [-timeout s] [--mog exe] [-- MogVMP options] | --where\n"
				  "  %s peel   identify|unpack|auto <image> [...] | --where   (packers and protectors)\n",
#ifdef _M_IX86
				  "x86", self, self, self, "",
#else
				  "x64", self, self, self, " [-reduce]", self, self,
#endif
				  self, self, self );
	return 2;
}

int main( int argc, const char** argv )
{
	const char* self = "vmpfuse-vtil";
#ifdef _M_IX86
	self = "vmpfuse-vtil32";
#endif
	if ( argc < 2 ) return usage( self );
	std::string cmd = argv[ 1 ];
	try
	{
		if ( cmd == "scan" ) return vmpfuse::scan_main( argc - 1, argv + 1 );
		if ( cmd == "vmenter" ) return vmpfuse::vmenter_main( argc - 1, argv + 1 );
		if ( cmd == "novmp" ) return vmpfuse::novmp_main( argc - 1, argv + 1 );
		if ( cmd == "dump" ) return vmpfuse::dump_main( argc - 1, argv + 1 );
		if ( cmd == "peel" ) return vmpfuse::peel_main( argc - 1, argv + 1 );
		if ( cmd == "mog" ) return vmpfuse::mog_main( argc - 1, argv + 1 );
#ifdef VMPFUSE_THRESH
		if ( cmd == "thresh" ) return vmpfuse::thresh_main( argc - 1, argv + 1 );
		if ( cmd == "reduce" ) return vmpfuse::reduce_main( argc - 1, argv + 1 );
#else
		if ( cmd == "thresh" || cmd == "reduce" )
		{
			std::fprintf( stderr, "%s: thresh is x64 only, use vmpfuse-vtil.exe\n", cmd.c_str() );
			return 2;
		}
#endif
	}
	catch ( const std::exception& ex )
	{
		std::fprintf( stderr, "%s: error: %s\n", cmd.c_str(), ex.what() );
		return 1;
	}
	return usage( self );
}
