// vmp-fusion `reduce`: thresh's reduction passes on a VTIL routine from any engine (NoVmp's .optimized.vtil, a
// thresh routine, VTIL's sample...). This is where the two VTIL engines meet: NoVmp lifts VMProtect 3.0 - 3.5 by
// its handler patterns, thresh's passes then remove what VTIL's optimizer cannot prove dead on its own (the
// integrity-check trap arms, stores to stack slots nothing reads, forks whose arms are the same).
//
//   vmpfuse-vtil reduce <in.vtil> [--image <pe>] [--out <file.vtil>] [--dump]
#include <cstdio>
#include <sstream>
#include <string>

#include "pe/pe.hpp"
#include "pe/tracer/tracer.hpp"
#include "vtil/passes/dead_stack/dead_stack.hpp"
#include "vtil/passes/fold_redundant_fork/fold_redundant_fork.hpp"
#include "vtil/passes/fold_tamper_fork/fold_tamper_fork.hpp"
#include "vtil/passes/mark_exits/mark_exits.hpp"
#include "vtil/passes/reg_dce/reg_dce.hpp"
#include "spdlog/spdlog.h"

#include "pe_view.hpp"
#include "reduce.hpp"

namespace vmpfuse
{
	bool reduce_available() { return true; }

	std::string reduce_stats::to_json() const
	{
		std::ostringstream s;
		s << "{\"instructions_before\":" << ins_before << ",\"instructions_after\":" << ins_after
		  << ",\"blocks_before\":" << blocks_before << ",\"blocks_after\":" << blocks_after << ",\"reg_dce\":" << reg_dce
		  << ",\"exits\":" << exits << ",\"tamper_forks\":" << tamper_forks << ",\"dead_stack\":" << dead_stack
		  << ",\"redundant_forks\":" << redundant_forks << "}";
		return s.str();
	}

	reduce_stats reduce_routine( vtil::routine* rtn, const std::vector<uint8_t>& image )
	{
		reduce_stats st;
		st.ins_before = rtn->num_instructions();
		st.blocks_before = rtn->num_blocks();

		// thresh's end of pipeline (its main.cpp): register DCE, computed leaf jumps -> exits, VTIL's optimizer,
		// then the VMProtect-specific folds
		st.reg_dce = vtil::passes::reg_dce( rtn );
		st.exits = vtil::passes::mark_exits( rtn );
		vtil::optimizer::apply_all( rtn );

		std::vector<uint8_t> copy = image;
		const Pe* pe = nullptr;
		if ( !copy.empty() )
		{
			pe_view pv( copy );
			if ( pv.pe64 ) pe = new Pe( copy, "image" );
		}
		if ( pe )
		{
			pe_aware_tracer tr{ *pe };
			st.tamper_forks = vtil::passes::fold_tamper_forks( rtn, tr, *pe );
			st.dead_stack = vtil::passes::dead_stack_removal( rtn, tr );
			st.redundant_forks = vtil::passes::fold_redundant_forks( rtn, tr );
		}
		else
		{
			// without the image: the passes that do not read it (the tracer is only consulted for image loads)
			static std::vector<uint8_t> dummy = [ ] {
				// a minimal PE32+ header, no section: every address is "never in image"... which would fold
				// every computed exit, so fold_tamper_forks is skipped here
				std::vector<uint8_t> b( 0x200, 0 );
				b[ 0 ] = 'M'; b[ 1 ] = 'Z'; b[ 0x3C ] = 0x40;
				b[ 0x40 ] = 'P'; b[ 0x41 ] = 'E';
				b[ 0x44 ] = 0x64; b[ 0x45 ] = 0x86; // machine amd64
				b[ 0x54 ] = 0xF0;                   // size of optional header
				b[ 0x58 ] = 0x0B; b[ 0x59 ] = 0x02; // PE32+
				return b;
			}();
			static Pe dummy_pe( dummy, "none" );
			pe_aware_tracer tr{ dummy_pe };
			st.dead_stack = vtil::passes::dead_stack_removal( rtn, tr );
			st.redundant_forks = vtil::passes::fold_redundant_forks( rtn, tr );
		}
		vtil::optimizer::apply_all( rtn );

		st.ins_after = rtn->num_instructions();
		st.blocks_after = rtn->num_blocks();
		return st;
	}

	int reduce_main( int argc, const char** argv )
	{
		if ( argc < 2 )
		{
			std::fprintf( stderr, "usage: vmpfuse-vtil reduce <in.vtil> [--image <pe>] [--out <file.vtil>] [--dump] [--json]\n" );
			return 2;
		}
		std::string in = argv[ 1 ], image, out;
		bool dump = false, json = false;
		for ( int i = 2; i < argc; i++ )
		{
			std::string a = argv[ i ];
			if ( a == "--image" && i + 1 < argc ) image = argv[ ++i ];
			else if ( a == "--out" && i + 1 < argc ) out = argv[ ++i ];
			else if ( a == "--dump" ) dump = true;
			else if ( a == "--json" ) json = true;
			else throw std::runtime_error( "unknown option " + a );
		}
		spdlog::set_level( spdlog::level::warn );

		vtil::routine* rtn = vtil::load_routine( in );
		std::vector<uint8_t> bytes;
		if ( !image.empty() ) bytes = pe_view::read_file( image );
		reduce_stats st = reduce_routine( rtn, bytes );
		if ( !out.empty() ) vtil::save_routine( rtn, out );
		if ( json )
			std::printf( "%s\n", st.to_json().c_str() );
		else
			std::fprintf( stderr, "[reduce] %zu -> %zu instructions, %zu -> %zu blocks (reg_dce %zu, exits %zu, tamper forks %zu, "
								  "dead stack %zu, redundant forks %zu)\n",
						  st.ins_before, st.ins_after, st.blocks_before, st.blocks_after, st.reg_dce, st.exits, st.tamper_forks,
						  st.dead_stack, st.redundant_forks );
		if ( dump ) vtil::debug::dump( rtn );
		return 0;
	}
}
