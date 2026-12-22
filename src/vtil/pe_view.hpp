// vmp-fusion: a small read-only view of a PE file (PE32 and PE32+), independent of the architecture the
// executable was built for. NoVmp's image_desc and thresh's Pe each read only their own architecture; the
// shared steps (VM entry discovery, function bounds from .pdata, the JSON reports) use this one.
#pragma once
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace vmpfuse
{
	struct pe_section
	{
		std::string name;
		uint32_t va = 0, vsize = 0, raw = 0, rawsize = 0, characteristics = 0;
		bool executable() const { return characteristics & 0x20000000; }
	};

	struct pe_view
	{
		std::vector<uint8_t> bytes;
		bool pe64 = false;
		uint16_t machine = 0;
		uint64_t image_base = 0;
		uint32_t size_of_image = 0;
		uint32_t entry_rva = 0;
		std::vector<pe_section> sections;
		uint32_t dir_rva[ 16 ] = {}, dir_size[ 16 ] = {};

		static std::vector<uint8_t> read_file( const std::string& path )
		{
			std::ifstream f( path, std::ios::binary );
			if ( !f.good() ) throw std::runtime_error( "cannot open " + path );
			return { std::istreambuf_iterator<char>( f ), {} };
		}

		explicit pe_view( std::vector<uint8_t> data ) : bytes( std::move( data ) )
		{
			if ( bytes.size() < 0x40 || bytes[ 0 ] != 'M' || bytes[ 1 ] != 'Z' ) throw std::runtime_error( "not a PE file (no MZ)" );
			uint32_t nt = rd<uint32_t>( 0x3C );
			if ( nt + 0x18 > bytes.size() || rd<uint32_t>( nt ) != 0x4550 ) throw std::runtime_error( "not a PE file (no PE signature)" );
			machine = rd<uint16_t>( nt + 4 );
			uint16_t nsec = rd<uint16_t>( nt + 6 );
			uint16_t optsize = rd<uint16_t>( nt + 20 );
			uint32_t opt = nt + 24;
			uint16_t magic = rd<uint16_t>( opt );
			if ( magic != 0x10B && magic != 0x20B ) throw std::runtime_error( "unknown optional header magic" );
			pe64 = magic == 0x20B;
			entry_rva = rd<uint32_t>( opt + 16 );
			image_base = pe64 ? rd<uint64_t>( opt + 24 ) : rd<uint32_t>( opt + 28 );
			size_of_image = rd<uint32_t>( opt + 56 );
			uint32_t dirs = opt + ( pe64 ? 112 : 96 );
			uint32_t ndirs = rd<uint32_t>( dirs - 4 );
			for ( uint32_t i = 0; i < 16 && i < ndirs; i++ )
			{
				dir_rva[ i ] = rd<uint32_t>( dirs + i * 8 );
				dir_size[ i ] = rd<uint32_t>( dirs + i * 8 + 4 );
			}
			uint32_t sh = opt + optsize;
			for ( uint16_t i = 0; i < nsec; i++, sh += 40 )
			{
				pe_section s;
				char name[ 9 ] = {};
				std::memcpy( name, at( sh, 8 ), 8 );
				s.name = name;
				s.vsize = rd<uint32_t>( sh + 8 );
				s.va = rd<uint32_t>( sh + 12 );
				s.rawsize = rd<uint32_t>( sh + 16 );
				s.raw = rd<uint32_t>( sh + 20 );
				s.characteristics = rd<uint32_t>( sh + 36 );
				sections.push_back( s );
			}
		}

		const char* arch() const { return pe64 ? "x64" : "x86"; }

		const pe_section* section_of( uint32_t rva ) const
		{
			for ( auto& s : sections )
				if ( rva >= s.va && rva < s.va + std::max( s.vsize, s.rawsize ) ) return &s;
			return nullptr;
		}

		// file offset of an RVA (headers map 1:1), nullopt outside the file
		std::optional<uint32_t> rva_to_off( uint32_t rva ) const
		{
			if ( !sections.empty() && rva < sections.front().va ) return rva < bytes.size() ? std::optional<uint32_t>( rva ) : std::nullopt;
			auto* s = section_of( rva );
			if ( !s || rva - s->va >= s->rawsize ) return std::nullopt;
			uint64_t off = uint64_t( s->raw ) + ( rva - s->va );
			if ( off >= bytes.size() ) return std::nullopt;
			return uint32_t( off );
		}

		const uint8_t* ptr( uint32_t rva, uint32_t len = 1 ) const
		{
			auto off = rva_to_off( rva );
			if ( !off || uint64_t( *off ) + len > bytes.size() ) return nullptr;
			return bytes.data() + *off;
		}

		// x64: the RUNTIME_FUNCTION of .pdata that contains rva ([begin, end) RVAs)
		std::optional<std::pair<uint32_t, uint32_t>> function_of( uint32_t rva ) const
		{
			if ( !pe64 || !dir_rva[ 3 ] ) return std::nullopt;
			const uint8_t* p = ptr( dir_rva[ 3 ], dir_size[ 3 ] );
			if ( !p ) return std::nullopt;
			for ( uint32_t i = 0; i + 12 <= dir_size[ 3 ]; i += 12 )
			{
				uint32_t b, e;
				std::memcpy( &b, p + i, 4 );
				std::memcpy( &e, p + i + 4, 4 );
				if ( rva >= b && rva < e ) return std::pair{ b, e };
			}
			return std::nullopt;
		}

	private:
		const uint8_t* at( uint64_t off, uint64_t len ) const
		{
			if ( off + len > bytes.size() ) throw std::runtime_error( "truncated PE file" );
			return bytes.data() + off;
		}
		template<typename T> T rd( uint64_t off ) const
		{
			T v;
			std::memcpy( &v, at( off, sizeof( T ) ), sizeof( T ) );
			return v;
		}
	};

	// One VM entry found by NoVmp's discovery: a `jmp rel32` (mid-routine) or `call rel32` whose target, in another
	// executable section, starts with `push imm32; call rel32` (the VMProtect VMENTER stub, the same 3.0 - 3.12).
	struct vm_entry
	{
		uint32_t site_rva = 0;    // the jmp / call in the protected code
		uint32_t vmenter_rva = 0; // its target: NoVmp's -vms value
		bool mid_routine = false; // jmp (true) or call (false)
		std::optional<std::pair<uint32_t, uint32_t>> function; // x64: .pdata bounds of the site
	};

	std::vector<vm_entry> discover_vm_entries( const pe_view& pe );

	inline std::string hex( uint64_t v )
	{
		char b[ 24 ];
		std::snprintf( b, sizeof( b ), "0x%llx", ( unsigned long long ) v );
		return b;
	}

	inline std::string json_str( const std::string& s )
	{
		std::string o = "\"";
		for ( char c : s )
		{
			if ( c == '"' || c == '\\' ) { o += '\\'; o += c; }
			else if ( ( unsigned char ) c < 0x20 ) { char b[ 8 ]; std::snprintf( b, sizeof( b ), "\\u%04x", c ); o += b; }
			else o += c;
		}
		return o + "\"";
	}
}
