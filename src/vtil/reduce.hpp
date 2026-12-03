// vmp-fusion: thresh's VMProtect-aware reduction passes, applied to any VTIL routine (NoVmp's included).
#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace vtil { struct routine; }

namespace vmpfuse
{
	struct reduce_stats
	{
		size_t ins_before = 0, ins_after = 0, blocks_before = 0, blocks_after = 0;
		size_t reg_dce = 0, exits = 0, tamper_forks = 0, dead_stack = 0, redundant_forks = 0;
		std::string to_json() const;
	};

	// image: the PE the routine was lifted from (fold_tamper_forks checks exit targets against it); may be empty,
	// then the passes that need the image are skipped. x64 builds only (thresh is x64).
	reduce_stats reduce_routine( vtil::routine* rtn, const std::vector<uint8_t>& image );
	bool reduce_available();
}
