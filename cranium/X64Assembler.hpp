

#pragma once
#define NOMINMAX

#include <vector>
#include <optional>
#include <array>
#include <chrono>
#include <random>
#include <cassert>
#include <algorithm>

class X64Assembler {
private:
	std::vector<uint8_t> code;

	void Emit(uint8_t byte)
	{
		code.push_back(byte);
	}

	void EmitWord(uint16_t word)
	{
		Emit(word & 0xFF);
		Emit((word >> 8) & 0xFF);
	}

	void EmitDword(uint32_t dword)
	{
		Emit(dword & 0xFF);
		Emit((dword >> 8) & 0xFF);
		Emit((dword >> 16) & 0xFF);
		Emit((dword >> 24) & 0xFF);
	}

	void EmitQword(uint64_t qword)
	{
		EmitDword(qword & 0xFFFFFFFF);
		EmitDword((qword >> 32) & 0xFFFFFFFF);
	}

	static uint8_t RandomReg()
	{
		static std::mt19937_64 rng{ std::random_device{}() };
		return static_cast<uint8_t>(rng() & 0xF);
	}

	static void EmitRandomNop(std::vector<uint8_t>& dst)
	{
		static const std::array<std::vector<uint8_t>, 7> nop_pool = {
			std::vector<uint8_t>{0x90},
			std::vector<uint8_t>{0x0F, 0x1F, 0x00},
			std::vector<uint8_t>{0x0F, 0x1F, 0x40, 0x00},
			std::vector<uint8_t>{0x0F, 0x1F, 0x44, 0x00, 0x00},
			std::vector<uint8_t>{0x66, 0x0F, 0x1F, 0x44, 0x00, 0x00},
			std::vector<uint8_t>{0x0F, 0x1F, 0x80, 0x00, 0x00, 0x00, 0x00},
			std::vector<uint8_t>{0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00}
		};
		static std::mt19937_64 rng{ std::random_device{}() };
		const auto& nop = nop_pool[rng() % nop_pool.size()];
		dst.insert(dst.end(), nop.begin(), nop.end());
	}

	static bool EmitRandomNopV2(std::vector<uint8_t>& code, size_t maxRemaining)
	{
		static std::mt19937 rng{ std::random_device{}() };

		static const std::array<std::vector<uint8_t>, 8> nop_pool = {
			std::vector<uint8_t>{0x90},
			std::vector<uint8_t>{0x66, 0x90},
			std::vector<uint8_t>{0x0F, 0x1F, 0x00},
			std::vector<uint8_t>{0x0F, 0x1F, 0x40, 0x00},
			std::vector<uint8_t>{0x0F, 0x1F, 0x44, 0x00, 0x00},
			std::vector<uint8_t>{0x66, 0x0F, 0x1F, 0x44, 0x00, 0x00},
			std::vector<uint8_t>{0x0F, 0x1F, 0x80, 0x00, 0x00, 0x00, 0x00},
			std::vector<uint8_t>{0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00}
		};

		std::vector<const std::vector<uint8_t>*> available_nops;
		for (const auto& nop : nop_pool)
		{
			if (nop.size() <= maxRemaining)
			{
				available_nops.push_back(&nop);
			}
		}

		if (available_nops.empty())
		{
			return false;
		}

		const auto& selected_nop = *available_nops[rng() % available_nops.size()];
		code.insert(code.end(), selected_nop.begin(), selected_nop.end());

		return true;
	}

public:
	X64Assembler() = default;

	void MovRax(uint64_t imm64)
	{
		Emit(0x48);
		Emit(0xB8);
		EmitQword(imm64);
	}

	void MovRcx(uint64_t imm64)
	{
		Emit(0x48);
		Emit(0xB9);
		EmitQword(imm64);
	}

	void MovRdx(uint64_t imm64)
	{
		Emit(0x48);
		Emit(0xBA);
		EmitQword(imm64);
	}

	void MovRbx(uint64_t imm64)
	{
		Emit(0x48);
		Emit(0xBB);
		EmitQword(imm64);
	}

	void MovRsp(uint64_t imm64)
	{
		Emit(0x48);
		Emit(0xBC);
		EmitQword(imm64);
	}

	void MovRbp(uint64_t imm64)
	{
		Emit(0x48);
		Emit(0xBD);
		EmitQword(imm64);
	}

	void MovRsi(uint64_t imm64)
	{
		Emit(0x48);
		Emit(0xBE);
		EmitQword(imm64);
	}

	void MovRdi(uint64_t imm64)
	{
		Emit(0x48);
		Emit(0xBF);
		EmitQword(imm64);
	}

	void MovR8(uint64_t imm64)
	{
		Emit(0x49);
		Emit(0xB8);
		EmitQword(imm64);
	}

	void MovR9(uint64_t imm64)
	{
		Emit(0x49);
		Emit(0xB9);
		EmitQword(imm64);
	}

	void MovR10(uint64_t imm64)
	{
		Emit(0x49);
		Emit(0xBA);
		EmitQword(imm64);
	}

	void MovR11(uint64_t imm64)
	{
		Emit(0x49);
		Emit(0xBB);
		EmitQword(imm64);
	}

	void MovR12(uint64_t imm64)
	{
		Emit(0x49);
		Emit(0xBC);
		EmitQword(imm64);
	}

	void MovR13(uint64_t imm64)
	{
		Emit(0x49);
		Emit(0xBD);
		EmitQword(imm64);
	}

	void MovR14(uint64_t imm64)
	{
		Emit(0x49);
		Emit(0xBE);
		EmitQword(imm64);
	}

	void MovR15(uint64_t imm64)
	{
		Emit(0x49);
		Emit(0xBF);
		EmitQword(imm64);
	}

	void MovRaxRcx()
	{
		Emit(0x48);
		Emit(0x89);
		Emit(0xC8);
	}

	void MovRcxRax()
	{
		Emit(0x48);
		Emit(0x89);
		Emit(0xC1);
	}

	void MovRdxRax()
	{
		Emit(0x48);
		Emit(0x89);
		Emit(0xC2);
	}

	void MovPtrRaxRcx()
	{
		Emit(0x48);
		Emit(0x89);
		Emit(0x08);
	}

	void MovRaxPtrRcx()
	{
		Emit(0x48);
		Emit(0x8B);
		Emit(0x01);
	}

	void MovPtrRcxRax()
	{
		Emit(0x48);
		Emit(0x89);
		Emit(0x01);
	}

	void MovRaxPtrRax()
	{
		Emit(0x48);
		Emit(0x8B);
		Emit(0x00);
	}

	void MovPtrRbxRax()
	{
		Emit(0x48);
		Emit(0x89);
		Emit(0x03);
	}

	void MovDwordPtrRcxEax()
	{
		Emit(0x89);
		Emit(0x01);
	}

	void JmpRax()
	{
		Emit(0xFF);
		Emit(0xE0);
	}

	void JmpRcx()
	{
		Emit(0xFF);
		Emit(0xE1);
	}

	void JmpRdx()
	{
		Emit(0xFF);
		Emit(0xE2);
	}

	void JmpRbx()
	{
		Emit(0xFF);
		Emit(0xE3);
	}

	void JmpRel32(int32_t offset)
	{
		Emit(0xE9);
		EmitDword(static_cast<uint32_t>(offset));
	}

	void JmpR10()
	{
    Emit(0x41);
    Emit(0xFF);
    Emit(0xE2);
    }

void JmpR11()
{
    Emit(0x41);
    Emit(0xFF);
    Emit(0xE3);
}

	static std::vector<uint8_t> CreateAbsoluteJump64(uint64_t targetAddress)
	{
		std::vector<uint8_t> code;
		code.reserve(10);

		code.push_back(0x48);
		code.push_back(0xB8);
		for (int i = 0; i < 8; i++)
		{
			code.push_back(static_cast<uint8_t>(targetAddress >> (i * 8)));
		}

		code.push_back(0xFF);
		code.push_back(0xE0);

		return code;
	}

	void CallRax()
	{
		Emit(0xFF);
		Emit(0xD0);
	}

	void CallRcx()
	{
		Emit(0xFF);
		Emit(0xD1);
	}

	void CallRel32(int32_t offset)
	{
		Emit(0xE8);
		EmitDword(static_cast<uint32_t>(offset));
	}

	void Ret()
	{
		Emit(0xC3);
	}

	void Ret(uint16_t stackCleanup)
	{
		Emit(0xC2);
		EmitWord(stackCleanup);
	}

	void PushRax() { Emit(0x50); }

	void PushRcx() { Emit(0x51); }

	void PushRdx() { Emit(0x52); }

	void PushRbx() { Emit(0x53); }

	void PushRsp() { Emit(0x54); }

	void PushRbp() { Emit(0x55); }

	void PushRsi() { Emit(0x56); }

	void PushRdi() { Emit(0x57); }

	void PushR8() { Emit(0x41); Emit(0x50); }

	void PushR9() { Emit(0x41); Emit(0x51); }

	void PushR10() { Emit(0x41); Emit(0x52); }

	void PushR11() { Emit(0x41); Emit(0x53); }

	void PushR12() { Emit(0x41); Emit(0x54); }

	void PushR13() { Emit(0x41); Emit(0x55); }

	void PushR14() { Emit(0x41); Emit(0x56); }

	void PushR15() { Emit(0x41); Emit(0x57); }

	void PopRax() { Emit(0x58); }

	void PopRcx() { Emit(0x59); }

	void PopRdx() { Emit(0x5A); }

	void PopRbx() { Emit(0x5B); }

	void PopRsp() { Emit(0x5C); }

	void PopRbp() { Emit(0x5D); }

	void PopRsi() { Emit(0x5E); }

	void PopRdi() { Emit(0x5F); }

	void PopR8() { Emit(0x41); Emit(0x58); }

	void PopR9() { Emit(0x41); Emit(0x59); }

	void PopR10() { Emit(0x41); Emit(0x5A); }

	void PopR11() { Emit(0x41); Emit(0x5B); }

	void PopR12() { Emit(0x41); Emit(0x5C); }

	void PopR13() { Emit(0x41); Emit(0x5D); }

	void PopR14() { Emit(0x41); Emit(0x5E); }

	void PopR15() { Emit(0x41); Emit(0x5F); }

	void PopQwordPtrRbx()
	{
		Emit(0x8F);
		Emit(0x03);
	}

	void SubRspImm8(uint8_t imm8)
	{
		Emit(0x48);
		Emit(0x83);
		Emit(0xEC);
		Emit(imm8);
	}

	void SubRspImm32(uint32_t imm32)
	{
		Emit(0x48);
		Emit(0x81);
		Emit(0xEC);
		EmitDword(imm32);
	}

	void AddRspImm8(uint8_t imm8)
	{
		Emit(0x48);
		Emit(0x83);
		Emit(0xC4);
		Emit(imm8);
	}

	void AddRspImm32(uint32_t imm32)
	{
		Emit(0x48);
		Emit(0x81);
		Emit(0xC4);
		EmitDword(imm32);
	}

	void XorRaxRax()
	{
		Emit(0x48);
		Emit(0x31);
		Emit(0xC0);
	}

	void XorRcxRcx()
	{
		Emit(0x48);
		Emit(0x31);
		Emit(0xC9);
	}

	void XorRdxRdx()
	{
		Emit(0x48);
		Emit(0x31);
		Emit(0xD2);
	}

	void AddRaxImm32(uint32_t imm32)
	{
		Emit(0x48);
		Emit(0x05);
		EmitDword(imm32);
	}

	void SubRaxImm32(uint32_t imm32)
	{
		Emit(0x48);
		Emit(0x2D);
		EmitDword(imm32);
	}

	void Nop()
	{
		Emit(0x90);
	}

	void Int3()
	{
		Emit(0xCC);
	}

	void Pushfq()
	{
		Emit(0x9C);
	}

	void Popfq()
	{
		Emit(0x9D);
	}

	void Cli()
	{
		Emit(0xFA);
	}

	void Sti()
	{
		Emit(0xFB);
	}

	size_t Size() const
	{
		return code.size();
	}

	const std::vector<uint8_t>& GetBytes() const
	{
		return code;
	}

	const uint8_t* Data() const
	{
		return code.data();
	}

	void Clear()
	{
		code.clear();
	}

	void Reserve(size_t size)
	{
		code.reserve(size);
	}

	void AlignTo(size_t alignment)
	{
		while (code.size() % alignment != 0)
		{
			Nop();
		}
	}

	void EmitRawBytes(const uint8_t* bytes, size_t count)
	{
		for (size_t i = 0; i < count; ++i)
		{
			Emit(bytes[i]);
		}
	}

	static inline std::mt19937_64& GetRNG()
	{
		thread_local std::mt19937_64 rng{ std::random_device{}() };
		return rng;

	}

	static std::vector<uint8_t> CreateSimpleHook(uint64_t targetAddress)
	{
		X64Assembler asm_builder;
		asm_builder.MovRax(targetAddress);
		asm_builder.JmpRax();
		return asm_builder.GetBytes();
	}

	static std::vector<uint8_t> CreateTrampolineHook(
		uint64_t hookFunction,
		uint64_t returnAddress,
		bool preserveFlags = true)
	{
		X64Assembler asm_builder;

		if (preserveFlags) asm_builder.Pushfq();

		asm_builder.PushRax();
		asm_builder.PushRcx();
		asm_builder.PushRdx();
		asm_builder.PushR8();
		asm_builder.PushR9();
		asm_builder.PushR10();
		asm_builder.PushR11();

		asm_builder.PushRbx();
		asm_builder.PushRbp();
		asm_builder.PushRsi();
		asm_builder.PushRdi();
		asm_builder.PushR12();
		asm_builder.PushR13();
		asm_builder.PushR14();
		asm_builder.PushR15();

		size_t pushed_bytes = preserveFlags ? 120 : 112;
		size_t alignment_needed = (16 - ((pushed_bytes + 8) % 16)) % 16;
		uint32_t total_alloc = 0x20 + static_cast<uint32_t>(alignment_needed);

		if (total_alloc <= 0xFF)
			asm_builder.SubRspImm8(static_cast<uint8_t>(total_alloc));
		else
			asm_builder.SubRspImm32(total_alloc);

		asm_builder.MovRax(hookFunction);
		asm_builder.CallRax();

		if (total_alloc <= 0xFF)
			asm_builder.AddRspImm8(static_cast<uint8_t>(total_alloc));
		else
			asm_builder.AddRspImm32(total_alloc);

		asm_builder.PopR15();
		asm_builder.PopR14();
		asm_builder.PopR13();
		asm_builder.PopR12();
		asm_builder.PopRdi();
		asm_builder.PopRsi();
		asm_builder.PopRbp();
		asm_builder.PopRbx();

		asm_builder.PopR11();
		asm_builder.PopR10();
		asm_builder.PopR9();
		asm_builder.PopR8();
		asm_builder.PopRdx();
		asm_builder.PopRcx();
		asm_builder.PopRax();

		if (preserveFlags) asm_builder.Popfq();

		asm_builder.MovRax(returnAddress);
		asm_builder.JmpRax();

		return asm_builder.GetBytes();
	}

	static std::vector<uint8_t> CreateFunctionCall(
		uint64_t functionAddress,
		uint64_t arg1 = 0,
		uint64_t arg2 = 0,
		uint64_t arg3 = 0,
		uint64_t arg4 = 0)
	{
		X64Assembler asm_builder;

		asm_builder.PushR10();
		asm_builder.PushR11();

		asm_builder.SubRspImm8(0x28);

		asm_builder.MovRcx(arg1);
		asm_builder.MovRdx(arg2);
		asm_builder.MovR8(arg3);
		asm_builder.MovR9(arg4);

		asm_builder.MovRax(functionAddress);
		asm_builder.CallRax();

		asm_builder.AddRspImm8(0x28);

		asm_builder.PopR11();
		asm_builder.PopR10();

		asm_builder.Ret();

		return asm_builder.GetBytes();
	}

	static std::vector<uint8_t> CreateFunctionCallEx(
		uint64_t functionAddress,
		const std::vector<uint64_t>& args)
	{
		X64Assembler asm_builder;

		if (args.size() > 8)
		{

			return {};
		}

		asm_builder.PushRax();
		asm_builder.PushRcx();
		asm_builder.PushRdx();
		asm_builder.PushR8();
		asm_builder.PushR9();
		asm_builder.PushR10();
		asm_builder.PushR11();

		size_t extra_args = (args.size() > 4) ? (args.size() - 4) : 0;
		size_t base_alloc = 32 + (extra_args * 8);
		size_t pushed_bytes = 56;
		size_t alignment = (16 - ((pushed_bytes + base_alloc + 8) % 16)) % 16;
		size_t total_alloc = base_alloc + alignment;

		if (total_alloc <= 0xFF)
			asm_builder.SubRspImm8(static_cast<uint8_t>(total_alloc));
		else
			asm_builder.SubRspImm32(static_cast<uint32_t>(total_alloc));

		if (args.size() > 0) asm_builder.MovRcx(args[0]);
		if (args.size() > 1) asm_builder.MovRdx(args[1]);
		if (args.size() > 2) asm_builder.MovR8(args[2]);
		if (args.size() > 3) asm_builder.MovR9(args[3]);

		for (size_t i = 4; i < args.size(); ++i)
		{

			uint64_t offset64 = 0x20ULL + ((i - 4) * 8ULL);

			if (offset64 > 0xFFFFFFFFULL)
			{
				throw std::runtime_error("Stack offset too large");
			}

			uint32_t stack_offset = static_cast<uint32_t>(offset64);

			printf("i=%zu, offset=0x%X\n", i, stack_offset);

			asm_builder.MovRax(args[i]);

			asm_builder.Emit(0x48);
			asm_builder.Emit(0x89);
			asm_builder.Emit(0x84);
			asm_builder.Emit(0x24);
			asm_builder.EmitDword(stack_offset);
		}

		asm_builder.MovRax(functionAddress);
		asm_builder.CallRax();

		asm_builder.PushRax();

		if (total_alloc <= 0xFF)
			asm_builder.AddRspImm8(static_cast<uint8_t>(total_alloc));
		else
			asm_builder.AddRspImm32(static_cast<uint32_t>(total_alloc));

		asm_builder.PopR10();

		asm_builder.PopR11();
		asm_builder.PopR10();
		asm_builder.PopR9();
		asm_builder.PopR8();
		asm_builder.PopRdx();
		asm_builder.PopRcx();
		asm_builder.PopRax();

		asm_builder.Ret();

		return asm_builder.GetBytes();
	}

	void SaveVolatileRegisters()
	{
		PushRax();
		PushRcx();
		PushRdx();
		PushR8();
		PushR9();
		PushR10();
		PushR11();
	}

	void RestoreVolatileRegisters()
	{
		PopR11();
		PopR10();
		PopR9();
		PopR8();
		PopRdx();
		PopRcx();
		PopRax();
	}

	void SaveNonVolatileRegisters()
	{
		PushRbx();
		PushRbp();
		PushRdi();
		PushRsi();
		PushR12();
		PushR13();
		PushR14();
		PushR15();
	}

	void RestoreNonVolatileRegisters() {

		PopR15();
		PopR14();
		PopR13();
		PopR12();
		PopRsi();
		PopRdi();
		PopRbp();
		PopRbx();
	}

	static std::vector<uint8_t> CreateMinimalHook(uint64_t targetAddress)
	{
		X64Assembler asm_builder;
		asm_builder.MovRax(targetAddress);
		asm_builder.JmpRax();
		return asm_builder.GetBytes();
	}

	static std::optional<int32_t> CalculateRelativeOffset(
		uint64_t fromAddress,
		uint64_t toAddress,
		size_t instructionSize = 5)
	{
		int64_t offset = static_cast<int64_t>(toAddress) -
			(static_cast<int64_t>(fromAddress) + instructionSize);

		if (offset > INT32_MAX || offset < INT32_MIN)
		{
			return std::nullopt;
		}

		return static_cast<int32_t>(offset);
	}

	static std::vector<uint8_t> PolymorphicHook(uint64_t targetAddress, size_t maxSafeSize = 12)
	{
		std::vector<uint8_t> code;
		auto& rng = GetRNG();

		enum JumpTechnique
		{
			MOV_RAX_JMP_RAX,
			MOV_RBX_JMP_RBX,

		};

		JumpTechnique tech = static_cast<JumpTechnique>(rng() % 2);

		switch (tech)
		{
		case MOV_RAX_JMP_RAX:

			code.insert(code.end(), { 0x48, 0xB8 });
			for (int i = 0; i < 8; i++)
				code.push_back((targetAddress >> (i * 8)) & 0xFF);
			code.insert(code.end(), { 0xFF, 0xE0 });
			break;

		case MOV_RBX_JMP_RBX:

			code.insert(code.end(), { 0x48, 0xBB });
			for (int i = 0; i < 8; i++)
				code.push_back((targetAddress >> (i * 8)) & 0xFF);
			code.insert(code.end(), { 0xFF, 0xE3 });
			break;

		}

		if (code.size() != 12)
		{
			std::cout << "Error ! Hook is " << code.size() << " instead of 12! Using fallback..." << std::endl;
			code =
			{
				0x48, 0xB8,
				(uint8_t)(targetAddress >> 0), (uint8_t)(targetAddress >> 8),
				(uint8_t)(targetAddress >> 16), (uint8_t)(targetAddress >> 24),
				(uint8_t)(targetAddress >> 32), (uint8_t)(targetAddress >> 40),
				(uint8_t)(targetAddress >> 48), (uint8_t)(targetAddress >> 56),
				0xFF, 0xE0
			};
		}

		std::cout << "Generating hook..." << std::endl;
		std::cout << "Technique: ";

		switch (tech)
		{
		case MOV_RAX_JMP_RAX: std::cout << "MOV RAX + JMP RAX"; break;
		case MOV_RBX_JMP_RBX: std::cout << "MOV RBX + JMP RBX"; break;
		}

		std::cout << "\nsize: " << code.size() << " bytes" << std::endl;
		std::cout << "Bytes: ";

		for (auto b : code) printf("%02X ", b);
		std::cout << "\nTarget: 0x" << std::hex << targetAddress << std::dec << std::endl;

		return code;
	}

	static std::vector<uint8_t> CreateImmediateReturn(uint32_t returnValue = 0)
	{
		return
		{
			0xB8,
			static_cast<uint8_t>(returnValue),
			static_cast<uint8_t>(returnValue >> 8),
			static_cast<uint8_t>(returnValue >> 16),
			static_cast<uint8_t>(returnValue >> 24),
			0xC3
		};
	}

	static bool IsWithinRelativeRange(uint64_t fromAddress, uint64_t toAddress, size_t instructionSize = 5)
	{
		auto offset = CalculateRelativeOffset(fromAddress, toAddress, instructionSize);
		return offset.has_value();
	}

	static std::vector<uint8_t> CreateNopSlide(size_t size)
	{
		std::vector<uint8_t> nops;
		nops.reserve(size + 8);

		while (nops.size() < size)
		{
			if (!EmitRandomNopV2(nops, size - nops.size()))
				break;
		}

		nops.resize(size);
		return nops;
	}

	static void AddRandomNops(std::vector<uint8_t>& code, size_t desiredCount, size_t maxTotalSize)
	{
		size_t remainingSpace = maxTotalSize - code.size();
		size_t actualCount = std::min(desiredCount, remainingSpace);

		for (size_t i = 0; i < actualCount; ++i)
		{
			size_t currentRemaining = maxTotalSize - code.size();
			if (currentRemaining == 0) break;

			if (!EmitRandomNopV2(code, currentRemaining))
			{
				break;
			}
		}
	}

};
