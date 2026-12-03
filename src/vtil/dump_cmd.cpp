// vmp-fusion `dump`: VTIL routines as text (Fathom's vtildump).
//
//   vmpfuse-vtil dump <file.vtil> [...]
#include <vtil/vtil>

#include <cstdio>
#include <exception>

namespace vmpfuse
{
	int dump_main( int argc, const char** argv )
	{
		if ( argc < 2 )
		{
			std::fprintf( stderr, "usage: vmpfuse-vtil dump <file.vtil> [...]\n" );
			return 2;
		}
		int failures = 0;
		for ( int i = 1; i < argc; i++ )
		{
			try
			{
				vtil::routine* rtn = vtil::load_routine( argv[ i ] );
				std::printf( "%s: %zu blocks, %zu instructions\n", argv[ i ], rtn->explored_blocks.size(), rtn->num_instructions() );
				vtil::debug::dump( rtn );
				// not deleted: the process ends (VTIL asserts when a loaded routine is deleted)
			}
			catch ( const std::exception& ex )
			{
				std::fprintf( stderr, "%s: %s\n", argv[ i ], ex.what() );
				failures++;
			}
		}
		return failures;
	}
}
