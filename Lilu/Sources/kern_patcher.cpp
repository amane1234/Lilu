//
//  kern_patcher.cpp
//  Lilu
//
//  Copyright © 2016-2017 vit9696. All rights reserved.
//

#include <Headers/kern_config.hpp>
#include <Headers/kern_compat.hpp>
#include <PrivateHeaders/kern_patcher.hpp>
#include <Headers/kern_patcher.hpp>
#include <Headers/kern_iokit.hpp>

#include "kern_relocate.hpp"

#include <mach/mach_types.h>

#include <IOKit/IOService.h>

#ifdef LILU_KEXTPATCH_SUPPORT
static KernelPatcher *that {nullptr};
#endif /* LILU_KEXTPATCH_SUPPORT */

IOSimpleLock *KernelPatcher::kernelWriteLock {nullptr};

KernelPatcher::Error KernelPatcher::getError() {
	return code;
}

void KernelPatcher::clearError() {
	code = Error::NoError;
}

void KernelPatcher::init() {
#ifdef LILU_COMPRESSION_SUPPORT
	if (WIOKit::usingPrelinkedCache()) {
		size_t id = loadKinfo("kernel", prelinkKernelPaths, arrsize(prelinkKernelPaths), true);
		if (getError() == Error::NoError && id == KernelID) {
			prelinkInfo = kinfos[KernelID];
		} else {
			DBGLOG("patcher", "got %d prelink error and %lu kernel id", static_cast<int>(getError()), id);
			clearError();
		}
	}
#endif

	if (!prelinkInfo) {
		size_t id = loadKinfo("kernel", kernelPaths, arrsize(kernelPaths), true);
		if (getError() != Error::NoError || id != KernelID) {
			DBGLOG("patcher", "got %d error and %lu kernel id", static_cast<int>(getError()), id);
			return;
		}
	}

	if (!kernelWriteLock) {
		kernelWriteLock = IOSimpleLockAlloc();
		if (!kernelWriteLock) {
			DBGLOG("patcher", "lock allocation failures");
			code = Error::LockError;
			return;
		}
	}

	if (kinfos[KernelID]->getRunningAddresses() != KERN_SUCCESS) {
		DBGLOG("patcher", "failed to get running kernel mach info");
		code = Error::KernRunningInitFailure;
		return;
	}
}

void KernelPatcher::deinit() {
	// Remove the patches
	if (kinfos.size() > 0) {
		if (MachInfo::setKernelWriting(true, kernelWriteLock) == KERN_SUCCESS) {
			for (size_t i = 0, n = kpatches.size(); i < n; i++) {
				kpatches[i]->restore();
			}
			MachInfo::setKernelWriting(false, kernelWriteLock);
		} else {
			SYSLOG("patcher", "failed to change kernel protection at patch removal");
		}
	}
	kpatches.deinit();

#ifdef LILU_KEXTPATCH_SUPPORT
	// The kext listeners are no longer routed, and init may be called again
	if (that == this) that = nullptr;
	khandlers.deinit();
	waitingForAlreadyLoadedKexts = false;
#endif /* LILU_KEXTPATCH_SUPPORT */

	// Deallocate kinfos, the deleter does not free the buffers they own
	for (size_t i = 0, n = kinfos.size(); i < n; i++)
		kinfos[i]->deinit();
	kinfos.deinit();
	// This one pointed to one of kinfos
	prelinkInfo = nullptr;
	routes.deinit();

	// It is assumed that only one active instance of KernelPatcher is allowed
	if (kernelWriteLock) {
		IOSimpleLockFree(kernelWriteLock);
		kernelWriteLock = nullptr;
	}
}

size_t KernelPatcher::loadKinfo(const char *id, const char * const paths[], size_t num, bool isKernel, bool fsonly, bool fsfallback) {
	for (size_t i = 0; i < kinfos.size(); i++) {
		if (kinfos[i]->objectId && !strcmp(kinfos[i]->objectId, id)) {
			DBGLOG("patcher", "found an already loaded MachInfo for %s at %lu", id, i);
			code = Error::AlreadyDone;
			return i;
		}
	}

	MachInfo *prelink = nullptr;
	if (!fsonly && !isKernel && kinfos.size() > KernelID)
		prelink = prelinkInfo;

	kern_return_t error;
	auto info = MachInfo::create(isKernel, id);
	if (!info) {
		SYSLOG("patcher", "failed to allocate MachInfo for %s", id);
		code = Error::MemoryIssue;
	} else if ((error = info->init(paths, num, prelink, fsfallback)) != KERN_SUCCESS) {
		if (error != KERN_NOT_SUPPORTED) {
			SYSLOG_COND(ADDPR(debugEnabled), "patcher", "failed to init MachInfo for %s", id);
			code = Error::NoKinfoFound;
		} else {
			DBGLOG("patcher", "ignoring %s because it is unused", id);
			code = Error::Unsupported;
		}
	} else if (!kinfos.push_back<2>(info)) {
		SYSLOG("patcher", "unable to store loaded MachInfo for %s", id);
		code = Error::MemoryIssue;
	} else {
		return kinfos.last();
	}

	if (info) {
		info->deinit();
		MachInfo::deleter(info);
	}

	return INVALID;
}

#ifdef LILU_KEXTPATCH_SUPPORT
size_t KernelPatcher::loadKinfo(KernelPatcher::KextInfo *info) {
	if (!info) {
		SYSLOG("patcher", "loadKinfo got a null info");
		code = Error::MemoryIssue;
		return INVALID;
	}

	if (info->loadIndex != KernelPatcher::KextInfo::Unloaded) {
		DBGLOG("patcher", "provided KextInfo (%s) has already been loaded at %lu index", info->id, info->loadIndex);
		return info->loadIndex;
	}

	auto idx = loadKinfo(info->id, info->paths, info->pathNum, false,
	                     info->sys[KextInfo::FSOnly], info->sys[KextInfo::FSFallback]);
	// Do not look at the error code, it may be left from an unrelated earlier failure
	if (idx != INVALID) {
		info->loadIndex = idx;
		DBGLOG("patcher", "loaded kinfo %s at %lu index", info->id, idx);
	}

	return idx;
}
#endif /* KEXTPATH_SUPPORT */

size_t KernelPatcher::updateRunningInfo(size_t id, mach_vm_address_t slide, size_t size, bool force) {
	if (id >= kinfos.size()) {
		SYSLOG("patcher", "invalid kinfo id %lu for running info update", id);
		return size;
	}

	if (kinfos[id]->getRunningAddresses(slide, size, force) != KERN_SUCCESS) {
		SYSLOG("patcher", "failed to retrieve running info");
		code = Error::KernRunningInitFailure;
	}

	// In 11.0 khandler's size only contains __TEXT. We need to update this.
	uint8_t *hdr = nullptr;
	size_t nsize = 0;
	kinfos[id]->getRunningPosition(hdr, nsize);
	return nsize > size ? nsize: size;
}

bool KernelPatcher::compatibleKernel(uint32_t min, uint32_t max) {
	return (min == KernelAny || min <= getKernelVersion()) &&
			(max == KernelAny || max >= getKernelVersion());
}

void KernelPatcher::eraseCoverageInstPrefix(mach_vm_address_t addr, size_t count) {
	eraseCoverageInstPrefix(addr, count, -1);
}

void KernelPatcher::eraseCoverageInstPrefix(mach_vm_address_t addr, size_t count, off_t limit) {
	static constexpr uint8_t IncInstPrefix[] {0x48, 0xFF, 0x05}; // inc qword ptr [rip + (disp32 in next 4 bytes)]
	static constexpr size_t IncInstSize {7};

	off_t totalInstSize = 0;
	for (size_t i = 0; i < count; i++) {
		// Nothing after a jump belongs to the prologue. In particular, a long jump of an already routed
		// function is followed by an address, which must not be mistaken for instructions.
		if (*reinterpret_cast<decltype(&LongJumpPrefix)>(addr) == LongJumpPrefix ||
			*reinterpret_cast<decltype(&SmallJumpPrefix)>(addr) == SmallJumpPrefix)
			break;

		auto instSize = Disassembler::quickInstructionSize(reinterpret_cast<mach_vm_address_t>(addr), 1);
		if (instSize == 0) break; // Unknown instruction

		if (instSize == IncInstSize && !memcmp(reinterpret_cast<void *>(addr), IncInstPrefix, sizeof(IncInstPrefix))) {
			auto status = MachInfo::setKernelWriting(true, KernelPatcher::kernelWriteLock);
			if (status == KERN_SUCCESS) {
				for (size_t j = 0; j < IncInstSize; j++)
					reinterpret_cast<uint8_t *>(addr)[j] = 0x90; // nop
				MachInfo::setKernelWriting(false, KernelPatcher::kernelWriteLock);
				DBGLOG("patcher", "coverage instruction patched, we're cleared for routing");
			} else {
				SYSLOG("patcher", "coverage instruction patch failed to change protection %d", status);
			}
		}
		totalInstSize += instSize;
		addr += instSize;

		if (limit > 0 && totalInstSize >= limit)
			break;
	}
}

mach_vm_address_t KernelPatcher::solveSymbol(size_t id, const char *symbol) {
	if (id < kinfos.size()) {
		auto addr = kinfos[id]->solveSymbol(symbol);
		if (addr) {
			return addr;
		}
	} else {
		SYSLOG("patcher", "invalid kinfo id %lu for %s symbol lookup", id, symbol);
	}

	code = Error::NoSymbolFound;
	return 0;
}

#ifdef LILU_KEXTPATCH_SUPPORT
void KernelPatcher::setupKextListening() {
	// We have already done this
	if (that) return;

	kextKmods = reinterpret_cast<kmod_info_t **>(solveSymbol(KernelID, "_kmod"));

	if (kextKmods) {
		DBGLOG("patcher", "_kmod address %p", kextKmods);
	} else {
		code = Error::NoSymbolFound;
		return;
	}

	// Allow static functions to access the patcher body. They may be called as soon as they are routed.
	that = this;

#if defined(__i386__)
	if (getKernelVersion() >= KernelVersion::SnowLeopard) {
#endif
		KernelPatcher::RouteRequest requests[] = {
			{ "__ZN6OSKext6unloadEv", onOSKextUnload, orgOSKextUnload },
			{ "__ZN6OSKext23saveLoadedKextPanicListEv", onOSKextSaveLoadedKextPanicList, orgOSKextSaveLoadedKextPanicList }
		};

		if (!routeMultiple(KernelID, requests, arrsize(requests))) {
			SYSLOG("patcher", "failed to route kext listener functions");
			code = Error::KextListeningFailure;
			// A function that is routed already needs the patcher body to call the original
			if (!orgOSKextUnload) that = nullptr;
		}
#if defined(__i386__)
	} else {
		// 10.5 and older do not have the OSKext class
		KernelPatcher::RouteRequest request("_kmod_create_internal", onKmodCreateInternal, orgKmodCreateInternal);
		if (!routeMultiple(KernelID, &request, 1)) {
			SYSLOG("patcher", "failed to route kext listener function");
			code = Error::KextListeningFailure;
			if (!orgKmodCreateInternal) that = nullptr;
		}
	}
#endif
}

void KernelPatcher::waitOnKext(KextHandler *handler) {
	if (!that) {
		SYSLOG("patcher", "you should have called setupKextListening first");
		code = Error::KextListeningFailure;
		return;
	}

	// If we need to process already loaded kexts, do it
	if (handler->loaded)
		waitingForAlreadyLoadedKexts = true;

	if (!khandlers.push_back<2>(handler)) {
		code = Error::MemoryIssue;
	}
}

void KernelPatcher::updateKextHandlerFeatures(KextInfo *info) {
	for (size_t i = 0; i < khandlers.size(); i++) {
		if (!strcmp(khandlers[i]->id, info->id)) {
			khandlers[i]->loaded |= info->sys[KextInfo::Loaded];
			khandlers[i]->reloadable |= info->sys[KextInfo::Reloadable];
			// The kext may already be there, and the first request might not have asked to look for it
			if (khandlers[i]->loaded)
				waitingForAlreadyLoadedKexts = true;
			break;
		}
	}
}

void KernelPatcher::applyLookupPatch(const LookupPatch *patch) {
	applyLookupPatch(patch, 0, 0);
}

void KernelPatcher::applyLookupPatch(const LookupPatch *patch, uint8_t *startingAddress, size_t maxSize) {
	if (!patch || (patch->kext && patch->kext->loadIndex == KextInfo::Unloaded)) {
		SYSLOG("patcher", "an invalid lookup patch provided");
		code = Error::MemoryIssue;
		return;
	}

	auto kinfo = kinfos[patch->kext ? patch->kext->loadIndex : KernelID];
	uint8_t *kextAddress;
	size_t kextSize;
	kinfo->getRunningPosition(kextAddress, kextSize);

	// We cannot know kernel size, assume maximum available for now.
	if (patch->kext == nullptr)
		kextSize = UINTPTR_MAX - reinterpret_cast<uintptr_t>(kextAddress);

	uint8_t *currentAddress = kextAddress;
	if (currentAddress < startingAddress)
		currentAddress = startingAddress;

	if (!currentAddress) {
		SYSLOG("patcher", "lookup patch provided for a kext that is not loaded");
		code = Error::MemoryIssue;
		return;
	}

	uint8_t *endingAddress = kextAddress + kextSize;
	uint8_t *maxBase = startingAddress ? startingAddress : kextAddress;
	if (maxSize > 0 && endingAddress > maxBase + maxSize)
		endingAddress = maxBase + maxSize;

	if (patch->size == 0 || endingAddress < currentAddress || static_cast<size_t>(endingAddress - currentAddress) < patch->size) {
		SYSLOG("patcher", "lookup patch of %lu bytes does not fit the searched area", patch->size);
		code = Error::MemoryIssue;
		return;
	}
	// The last address a match can start at
	endingAddress -= patch->size;

	size_t changes {0};

	if (MachInfo::setKernelWriting(true, kernelWriteLock) != KERN_SUCCESS) {
		SYSLOG("patcher", "lookup patching failed to write to kernel");
		code = Error::MemoryProtection;
		return;
	}

	for (size_t i = 0; currentAddress <= endingAddress && (i < patch->count || patch->count == 0); i++) {
		while (currentAddress <= endingAddress && memcmp(currentAddress, patch->find, patch->size) != 0)
			currentAddress++;

		if (currentAddress <= endingAddress) {
			for (size_t j = 0; j < patch->size; j++)
				currentAddress[j] = patch->replace[j];
			changes++;
			// Continue after the replaced bytes, they must not be matched again
			currentAddress += patch->size;
		}
	}

	if (MachInfo::setKernelWriting(false, kernelWriteLock) != KERN_SUCCESS) {
		SYSLOG("patcher", "lookup patching failed to disable kernel writing");
		code = Error::MemoryProtection;
		return;
	}

	if (patch->count ? changes != patch->count : changes == 0) {
		SYSLOG_COND(ADDPR(debugEnabled), "patcher", "lookup patching applied only %lu patches out of %lu", changes, patch->count);
		code = Error::MemoryIssue;
	}
}
#else
void KernelPatcher::setupKextListening() {
	code = Error::Unsupported;
}
#endif /* LILU_KEXTPATCH_SUPPORT */

void KernelPatcher::freeFileBufferResources() {
	if (kinfos.size() > KernelID)
		kinfos[KernelID]->freeFileBufferResources();
}

void KernelPatcher::activate() {
#ifdef LILU_KEXTPATCH_SUPPORT
	if (getKernelVersion() >= KernelVersion::BigSur && waitingForAlreadyLoadedKexts) {
		waitingForAlreadyLoadedKexts = false;
		// The notifications are ignored until we are activated, and processing the loaded kexts takes time.
		// Go on until no other thread loads a kext in the meantime.
		kmod_info_t *processed = nullptr;
		while (kextKmods && *kextKmods != processed) {
			kmod_info_t *latest = *kextKmods;
			processAlreadyLoadedKexts(latest, processed);
			processed = latest;
		}
	}
#endif

	atomic_store_explicit(&activated, true, memory_order_relaxed);
}

mach_vm_address_t KernelPatcher::routeFunction(mach_vm_address_t from, mach_vm_address_t to, bool buildWrapper, bool kernelRoute, bool revertible) {
	return routeFunctionInternal(from, to, buildWrapper, kernelRoute, revertible);
}

mach_vm_address_t KernelPatcher::routeFunctionLong(mach_vm_address_t from, mach_vm_address_t to, bool buildWrapper, bool kernelRoute, bool revertible) {
	return routeFunctionInternal(from, to, buildWrapper, kernelRoute, revertible, JumpType::Long);
}

mach_vm_address_t KernelPatcher::routeFunctionShort(mach_vm_address_t from, mach_vm_address_t to, bool buildWrapper, bool kernelRoute, bool revertible) {
	return routeFunctionInternal(from, to, buildWrapper, kernelRoute, revertible, JumpType::Short);
}

mach_vm_address_t KernelPatcher::routeFunctionInternal(mach_vm_address_t from, mach_vm_address_t to, bool buildWrapper, bool kernelRoute, bool revertible, JumpType jumpType, MachInfo *info, mach_vm_address_t *org) {
	mach_vm_address_t diff = (to - (from + SmallJump));
	int32_t newArgument = static_cast<int32_t>(diff);

	DBGLOG("patcher", "from " PRIKADDR " to " PRIKADDR " diff " PRIKADDR " argument %X", CASTKADDR(from), CASTKADDR(to), CASTKADDR(diff), newArgument);

	bool absolute {false};

	if (diff != static_cast<mach_vm_address_t>(newArgument)) {
		DBGLOG("patcher", "will use absolute jumping to " PRIKADDR, CASTKADDR(to));
		absolute = true;
	}
	
	if (jumpType == JumpType::Long) {
		absolute = true;
	} else if (jumpType == JumpType::Short && absolute) {
		DBGLOG("patcher", "cannot do short jump from " PRIKADDR " to " PRIKADDR, CASTKADDR(from), CASTKADDR(to));
		code = Error::MemoryIssue;
		return EINVAL;
	}

	// If this function starts with a jump, it was most likely routed by another plugin. Then its jump is redirected to
	// the new function, and the previous destination is called as "original". This does not depend on the jump types
	// the plugins ask for, as nothing but the destination changes.
	JumpType prevJump;
	mach_vm_address_t trampoline = readChain(from, prevJump);
	mach_vm_address_t addressSlot = 0;
	if (trampoline) {
		// A kext can be processed again, and a reloaded one from a kernel collection keeps its changed code.
		// Adding the same function to the chain twice would make it call itself forever.
		for (size_t i = 0; i < routes.size(); i++) {
			if (routes[i].from == from && routes[i].to == to) {
				DBGLOG("patcher", PRIKADDR " is already routed to " PRIKADDR, CASTKADDR(from), CASTKADDR(to));
				if (org) *org = routes[i].org;
				return buildWrapper ? routes[i].org : 0;
			}
		}

		// In case we were requested to make unconditional route, still obey, but this
		// is an unsupported configuration, as it breaks previous plugin...
		if (!buildWrapper) trampoline = 0;
		if (org) *org = trampoline;

		// This is not reverted, since the first route restores the function.
		if (!routes.push_back<4>({from, to, trampoline, 0})) {
			code = Error::MemoryIssue;
		} else if (redirectRoute(from, to, prevJump, kernelRoute)) {
			return trampoline;
		} else {
			routes.erase(routes.last());
		}

		SYSLOG("patcher", "cannot redirect the previous route at " PRIKADDR, CASTKADDR(from));
		if (org) *org = 0;
		return EINVAL;
	}

	// The function is not routed, forget about the routes of a kext that used this address before
	for (size_t i = routes.size(); i > 0; i--) {
		if (routes[i - 1].from == from)
			routes.erase(i - 1);
	}

	if (buildWrapper) {
		if (info && absolute && (jumpType == JumpType::Auto || jumpType == JumpType::Long)) {
			addressSlot = info->getAddressSlot();
			DBGLOG("patcher", "using slotted jumping via " PRIKADDR, CASTKADDR(addressSlot));
		}
		trampoline = createTrampoline(from, absolute ? (addressSlot ? MediumJump : LongJump) : SmallJump);
		if (!trampoline) return EINVAL;
	}

	// Write original function before making route to avoid null pointer dereference.
	if (org) *org = trampoline;

	if (!routes.push_back<4>({from, to, trampoline, addressSlot})) {
		code = Error::MemoryIssue;
		if (org) *org = 0;
		return EINVAL;
	}

	// In case we already a trampoline to return, do not return it.
	Patch::All *opcode = nullptr, *argument = nullptr, *disp = nullptr;
	// The reason to use slots is to reduce the patch size even for absolute patches.
	// In this case we store 6 bytes of indirect jmp with the target address itself being
	// put in the beginning of the image, right after the Mach-O commands.
	// This solves the problem of having short prologues followed by non-movable
	// commands like mov rax, <vtable_address> commonly found in 11.0 (e.g. ATIController::start).

	if (addressSlot) {
		patch.m.opcode = LongJumpPrefix;
		patch.m.argument = static_cast<uint32_t>(addressSlot - (from + MediumJump));
		patch.sourceIt<decltype(patch.m)>(from);

		opcode = Patch::create<Patch::Variant::U16>(from + offsetof(FunctionPatch, m.opcode), patch.m.opcode);
		argument = Patch::create<Patch::Variant::U32>(from + offsetof(FunctionPatch, m.argument), patch.m.argument);
		disp = Patch::create<Patch::Variant::U64>(addressSlot, to);
	} else if (absolute) {
		patch.l.opcode = LongJumpPrefix;
#if defined(__i386__)
		patch.l.argument = static_cast<uint32_t>(from + MediumJump);
		patch.l.disp = static_cast<uint32_t>(to);
#elif defined(__x86_64__)
		patch.l.argument = 0;
		patch.l.disp = to;
#else
#error Unsupported arch
#endif
		patch.sourceIt<decltype(patch.l)>(from);

		opcode = Patch::create<Patch::Variant::U16>(from + offsetof(FunctionPatch, l.opcode), patch.l.opcode);
		argument = Patch::create<Patch::Variant::U32>(from + offsetof(FunctionPatch, l.argument), patch.l.argument);
#if defined(__i386__)
		disp = Patch::create<Patch::Variant::U32>(from + offsetof(FunctionPatch, l.disp), patch.l.disp);
#elif defined(__x86_64__)
		disp = Patch::create<Patch::Variant::U64>(from + offsetof(FunctionPatch, l.disp), patch.l.disp);
#else
#error Unsupported arch
#endif
	} else {
		patch.s.opcode = SmallJumpPrefix;
		patch.s.argument = newArgument;
		patch.sourceIt<decltype(patch.s)>(from);

		opcode = Patch::create<Patch::Variant::U8>(from + offsetof(FunctionPatch, s.opcode), patch.s.opcode);
		argument = Patch::create<Patch::Variant::U32>(from + offsetof(FunctionPatch, s.argument), patch.s.argument);
	}

	if (!opcode || !argument || ((absolute || addressSlot) && !disp)) {
		SYSLOG("patcher", "cannot create the necessary patches");
		code = Error::MemoryIssue;
		if (opcode) Patch::deleter(opcode);
		if (argument) Patch::deleter(argument);
		if (disp) Patch::deleter(disp);
		return EINVAL;
	}

	if (kernelRoute && MachInfo::setKernelWriting(true, kernelWriteLock) != KERN_SUCCESS) {
		SYSLOG("patcher", "cannot change kernel memory protection");
		code = Error::MemoryProtection;
		Patch::deleter(opcode); Patch::deleter(argument);
		if (disp) Patch::deleter(disp);
		return EINVAL;
	}

	if (addressSlot)
		disp->patch();

	// Try to perform atomic swapping to avoid corrupting instructions.
	// Functions will be 16-byte aligned most of the time.
	if (addressSlot || !absolute) {
		if ((from & (sizeof(uint64_t)-1)) == 0) {
			auto p = reinterpret_cast<_Atomic(uint64_t) *>(from);
			atomic_store(p, patch.value64);
		} else {
			opcode->patch();
			argument->patch();
		}
#if defined(__x86_64__)
	} else if ((from & (sizeof(unsigned __int128)-1)) == 0) {
		auto p = reinterpret_cast<_Atomic(unsigned __int128) *>(from);
		atomic_store(p, patch.value128);
#endif
	} else {
		disp->patch();
		opcode->patch();
		argument->patch();
	}

	if (kernelRoute) {
		MachInfo::setKernelWriting(false, kernelWriteLock);

		if (revertible) {
			Patch::All *patches[] {opcode, argument, disp};
			const size_t total = disp ? 3 : 2;

			// Reserve first, so that storing the patches below cannot fail half way
			if (kpatches.reserve<4>(kpatches.size() + total)) {
				for (size_t i = 0; i < total; i++) {
					if (!kpatches.push_back<4>(patches[i]))
						Patch::deleter(patches[i]);
				}
				return trampoline;
			}

			SYSLOG("patcher", "failed to store patches for later removal, you are in trouble");
		}
	}

	Patch::deleter(opcode); Patch::deleter(argument);
	if (disp) Patch::deleter(disp);
	return trampoline;
}

mach_vm_address_t KernelPatcher::routeBlock(mach_vm_address_t from, const uint8_t *opcodes, size_t opnum, bool buildWrapper, bool kernelRoute) {
	// Simply overwrite the function in the easiest case
	if (!buildWrapper) {
		if (!kernelRoute || MachInfo::setKernelWriting(true, kernelWriteLock) == KERN_SUCCESS) {
			lilu_os_memcpy(reinterpret_cast<void *>(from), opcodes, opnum);
			if (kernelRoute)
				MachInfo::setKernelWriting(false, kernelWriteLock);
		} else {
			SYSLOG("patcher", "block overwrite failed to change protection");
			code = Error::MemoryProtection;
			return EINVAL;
		}

		return 0;
	} else if (!kernelRoute) {
		SYSLOG("patcher", "cannot generate blocks outside the kernelspace");
		code = Error::MemoryProtection;
		return EINVAL;
	}

	// Otherwise generate a trampoline with opcodes
	mach_vm_address_t trampoline = createTrampoline(from, LongJump, opcodes, opnum);
	if (!trampoline) return EINVAL;

	// And redirect the original function to it, for blocks do not care either.
	return routeFunctionInternal(from, trampoline) == 0 ? trampoline : EINVAL;
}

bool KernelPatcher::routeMultiple(size_t id, RouteRequest *requests, size_t num, mach_vm_address_t start, size_t size, bool kernelRoute, bool force) {
	return routeMultipleInternal(id, requests, num, start, size, kernelRoute, force);
}

bool KernelPatcher::routeMultipleLong(size_t id, RouteRequest *requests, size_t num, mach_vm_address_t start, size_t size, bool kernelRoute, bool force) {
	return routeMultipleInternal(id, requests, num, start, size, kernelRoute, force, JumpType::Long);
}

bool KernelPatcher::routeMultipleShort(size_t id, RouteRequest *requests, size_t num, mach_vm_address_t start, size_t size, bool kernelRoute, bool force) {
	return routeMultipleInternal(id, requests, num, start, size, kernelRoute, force, JumpType::Short);
}

bool KernelPatcher::findPattern(const void *pattern, const void *patternMask, size_t patternSize, const void *data, size_t dataSize, size_t *dataOffset) {
	if (patternSize == 0 || dataSize < patternSize)
		return false;

	size_t currOffset = *dataOffset;
	size_t lastOffset = dataSize - patternSize;

	const uint8_t *d = (const uint8_t *) data;
	const uint8_t *ptn = (const uint8_t *) pattern;
	const uint8_t *ptnMask = (const uint8_t *) patternMask;

	if (patternMask == nullptr) {
		while (currOffset <= lastOffset) {
			size_t i;
			for (i = 0; i < patternSize; i++) {
				if (d[currOffset + i] != ptn[i])
					break;
			}

			if (i == patternSize) {
				*dataOffset = currOffset;
				return true;
			}

			currOffset++;
		}
	} else {
		while (currOffset <= lastOffset) {
			size_t i;
			for (i = 0; i < patternSize; i++) {
				if ((d[currOffset + i] & ptnMask[i]) != ptn[i])
					break;
			}

			if (i == patternSize) {
				*dataOffset = currOffset;
				return true;
			}

			currOffset++;
		}
	}

	return false;
}

bool KernelPatcher::findAndReplaceWithMask(void *data, size_t dataSize, const void *find, size_t findSize, const void *findMask, size_t findMaskSize, const void *replace, size_t replaceSize, const void *replaceMask, size_t replaceMaskSize, size_t count, size_t skip) {
	if (dataSize < findSize) return false;
	// the masks, and a masked replacement, are accessed for findSize bytes
	if (findMask && findMaskSize < findSize) return false;
	if (replaceMask && (replaceSize < findSize || replaceMaskSize < findSize)) return false;
	
	uint8_t *d = (uint8_t *) data;
	const uint8_t *repl = (const uint8_t *) replace;
	const uint8_t *replMsk = (const uint8_t *) replaceMask;

	size_t replCount = 0;
	size_t dataOffset = 0;

	while (true) {
		bool found = findPattern(find, findMask, findSize, data, dataSize, &dataOffset);
		if (!found) break;

		// dataOffset + findSize - 1 is guaranteed to be a valid offset here. As
		// dataSize can at most be SIZE_T_MAX, the maximum valid offset is
		// SIZE_T_MAX - 1. In consequence, dataOffset + findSize cannot wrap around.

		// skip this finding if requested
		if (skip > 0) {
			skip--;
			dataOffset += findSize;
			continue;
		}

		// a longer replacement must not run past the end of the data
		if (replaceMask == nullptr && replaceSize > dataSize - dataOffset)
			break;

		if (UNLIKELY(MachInfo::setKernelWriting(true, KernelPatcher::kernelWriteLock) != KERN_SUCCESS)) {
			SYSLOG("patcher", "failed to obtain write permissions for f/r");
			return false;
		}

		// perform replacement
		if (replaceMask == nullptr) {
			lilu_os_memcpy(&d[dataOffset], replace, replaceSize);
		} else {
			for (size_t i = 0; i < findSize; i++)
				d[dataOffset + i] = (d[dataOffset + i] & ~replMsk[i]) | (repl[i] & replMsk[i]);
		}

		if (UNLIKELY(MachInfo::setKernelWriting(false, KernelPatcher::kernelWriteLock) != KERN_SUCCESS)) {
			SYSLOG("patcher", "failed to restore write permissions for f/r");
		}

		replCount++;
		// Go past the found bytes and past the written ones. replaceSize may be smaller, even 0.
		dataOffset += replaceMask == nullptr && replaceSize > findSize ? replaceSize : findSize;

		// check replace count if requested
		if (count > 0) {
			count--;
			if (count == 0)
				break;
		}
	}

	return replCount > 0;
}

bool KernelPatcher::routeMultipleInternal(size_t id, RouteRequest *requests, size_t num, mach_vm_address_t start, size_t size, bool kernelRoute, bool force, JumpType jump) {
	bool errorsFound = false;
	for (size_t i = 0; i < num; i++) {
		auto &request = requests[i];

		if (!request.symbol)
			continue;

		if (start || size)
			request.from = solveSymbol(id, request.symbol, start, size, true);
		else
			request.from = solveSymbol(id, request.symbol);
		if (!request.from) {
			SYSLOG("patcher", "failed to solve %s, err %d", request.symbol, static_cast<int>(getError()));
			clearError();
			errorsFound = true;
			if (!force) return false;
		}
	}

	for (size_t i = 0; i < num; i++) {
		auto &request = requests[i];
		if (!request.from) continue;
		if (request.to) eraseCoverageInstPrefix(request.from, 5, LongJump);
		auto wrapper = routeFunctionInternal(request.from, request.to, request.org, kernelRoute, true, jump, kinfos[id], request.org);
		if (request.org) {
			if (wrapper && wrapper != EINVAL) {
				DBGLOG("patcher", "wrapped %s", request.symbol);
			} else {
				SYSLOG("patcher", "failed to wrap %s, err %d", request.symbol, static_cast<int>(getError()));
				clearError();
				errorsFound = true;
				if (!force) return false;
			}
		} else {
			// In non-wraper mode 0 means success
			if (wrapper == 0) {
				DBGLOG("patcher", "routed %s", request.symbol);
			} else {
				SYSLOG("patcher", "failed to route %s, err %d", request.symbol, static_cast<int>(getError()));
				clearError();
				errorsFound = true;
				if (!force) return false;
			}
		}
	}

	return !errorsFound;
}

uint8_t KernelPatcher::tempExecutableMemory[TempExecutableMemorySize] __attribute__((section("__TEXT,__text")));

mach_vm_address_t KernelPatcher::readChain(mach_vm_address_t from, JumpType &jumpType) {
	// Note, unaligned access for simplicity
	if (*reinterpret_cast<decltype(&LongJumpPrefix)>(from) == LongJumpPrefix) {
#if defined(__i386__)
		auto disp = *reinterpret_cast<uint32_t *>(from + sizeof(LongJumpPrefix));
		jumpType = JumpType::Long;
		// mach_vm_address_t is 64-bit here, while the stored address is not
		return *reinterpret_cast<uint32_t *>(disp);
#elif defined(__x86_64__)
		auto disp = *reinterpret_cast<int32_t *>(from + sizeof(LongJumpPrefix));
		jumpType = disp != 0 ? JumpType::Medium : JumpType::Long;
		return *reinterpret_cast<mach_vm_address_t *>(from + MediumJump + disp);
#else
#error Unsupported arch
#endif
	}
	if (*reinterpret_cast<decltype(&SmallJumpPrefix)>(from) == SmallJumpPrefix) {
		jumpType = JumpType::Short;
		return from + SmallJump + *reinterpret_cast<int32_t *>(from + sizeof(SmallJumpPrefix));
	}
	return 0;
}

mach_vm_address_t KernelPatcher::createLongJump(mach_vm_address_t to) {
	if (tempExecutableMemoryOff + LongJump >= TempExecutableMemorySize) {
		SYSLOG("patcher", "not enough executable memory for a jump");
		return 0;
	}

	auto jump = reinterpret_cast<uint8_t *>(tempExecutableMemory) + tempExecutableMemoryOff;
	auto address = static_cast<uintptr_t>(to);
	// A copy is needed, since a static constexpr member has no address
	auto opcode = LongJumpPrefix;
#if defined(__i386__)
	auto argument = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(jump) + MediumJump);
#else
	uint32_t argument = 0;
#endif

	if (MachInfo::setKernelWriting(true, kernelWriteLock) != KERN_SUCCESS)
		return 0;
	lilu_os_memcpy(jump, &opcode, sizeof(opcode));
	lilu_os_memcpy(jump + sizeof(opcode), &argument, sizeof(argument));
	lilu_os_memcpy(jump + MediumJump, &address, sizeof(address));
	MachInfo::setKernelWriting(false, kernelWriteLock);

	tempExecutableMemoryOff += LongJump;
	return reinterpret_cast<mach_vm_address_t>(jump);
}

bool KernelPatcher::redirectRoute(mach_vm_address_t from, mach_vm_address_t to, JumpType prevJump, bool kernelRoute) {
	// Other processors may be executing the function, thus every change here is a single write.
	mach_vm_address_t pointer = 0;
	if (prevJump == JumpType::Long || prevJump == JumpType::Medium) {
#if defined(__i386__)
		pointer = *reinterpret_cast<uint32_t *>(from + sizeof(LongJumpPrefix));
#else
		pointer = from + MediumJump + *reinterpret_cast<int32_t *>(from + sizeof(LongJumpPrefix));
#endif
		// The function itself may be a jump through a pointer shared with something else, which must not change
		bool ours = pointer == from + MediumJump;
		for (size_t i = 0; !ours && i < routes.size(); i++)
			ours = routes[i].from == from && routes[i].slot == pointer;
		if (!ours) pointer = 0;
	}

	int32_t argument = 0;
	if (!pointer) {
		// There is only enough space for a short jump
		auto isReachable = [from, &argument](mach_vm_address_t address) {
			auto diff = static_cast<int64_t>(address - (from + SmallJump));
			argument = static_cast<int32_t>(diff);
			return sizeof(void *) == sizeof(uint32_t) || diff == argument;
		};

		if (!isReachable(to)) {
			auto jump = createLongJump(to);
			if (!jump || !isReachable(jump)) {
				code = Error::MemoryIssue;
				return false;
			}
		}
	}

	if (kernelRoute && MachInfo::setKernelWriting(true, kernelWriteLock) != KERN_SUCCESS) {
		SYSLOG("patcher", "cannot change kernel memory protection");
		code = Error::MemoryProtection;
		return false;
	}

	if (pointer) {
		*reinterpret_cast<volatile uintptr_t *>(pointer) = static_cast<uintptr_t>(to);
	} else if (prevJump == JumpType::Short) {
		*reinterpret_cast<volatile int32_t *>(from + sizeof(SmallJumpPrefix)) = argument;
	} else {
		// Bytes 5 and later are not executed anymore
		patch.s.opcode = SmallJumpPrefix;
		patch.s.argument = argument;
		patch.sourceIt<decltype(patch.s)>(from);
		*reinterpret_cast<volatile uint64_t *>(from) = patch.value64;
	}

	if (kernelRoute)
		MachInfo::setKernelWriting(false, kernelWriteLock);

	DBGLOG("patcher", "redirected the previous route at " PRIKADDR " to " PRIKADDR, CASTKADDR(from), CASTKADDR(to));
	return true;
}

mach_vm_address_t KernelPatcher::createTrampoline(mach_vm_address_t func, size_t min, const uint8_t *opcodes, size_t opnum) {
	// Doing it earlier to workaround stack corruption due to a possible 10.12 bug.
	// Otherwise in rare cases there will be random KPs with corrupted stack data.
	if (MachInfo::setKernelWriting(true, kernelWriteLock) != KERN_SUCCESS) {
		SYSLOG("patcher", "failed to set executable permissions");
		code = Error::MemoryProtection;
		return 0;
	}

	// Relative destination offset
	size_t off = Disassembler::quickInstructionSize(func, min);

	if (!off || off > PAGE_SIZE - LongJump) {
		MachInfo::setKernelWriting(false, kernelWriteLock);
		SYSLOG("patcher", "unsupported destination offset %lu", off);
		code = Error::DisasmFailure;
		return 0;
	}

	uint8_t *tempDataPtr = reinterpret_cast<uint8_t *>(tempExecutableMemory) + tempExecutableMemoryOff;
	size_t tempDataSize = TempExecutableMemorySize - tempExecutableMemoryOff;

	// This is the minimum, the moved prologue may be longer than the original one
	if (opnum + off + LongJump >= tempDataSize) {
		MachInfo::setKernelWriting(false, kernelWriteLock);
		SYSLOG("patcher", "not enough executable memory requested %lu have %lu", opnum + off + LongJump, tempDataSize);
		code = Error::DisasmFailure;
	} else {
		// Copy the opcodes if any
		if (opnum > 0)
			lilu_os_memcpy(tempDataPtr, opcodes, opnum);

		// Move the prologue, and fix whatever is not PIC
		uint8_t *prologue = tempDataPtr + opnum;
		size_t prologueSize = tempDataSize - opnum - LongJump - 1;
		size_t moved = Relocation::moveInstructions<sizeof(void *) == sizeof(uint64_t)>(prologue, prologueSize,
			reinterpret_cast<uintptr_t>(prologue), reinterpret_cast<uint8_t *>(func), func, off, Disassembler::hde_disasm);

		// This memory will be used for the next function, where the leftovers could be mistaken for a jump
		if (!moved)
			memset(tempDataPtr, 0, tempDataSize);

		MachInfo::setKernelWriting(false, kernelWriteLock);

		if (!moved) {
			SYSLOG("patcher", "cannot move the prologue at " PRIKADDR, CASTKADDR(func));
			code = Error::DisasmFailure;
			return 0;
		}

		tempExecutableMemoryOff += opnum + moved + LongJump;

		// Clear previous error to not rely on the user
		clearError();

		// Add a jump, this one type is honestly irrelevant to us, thus auto.
		routeFunctionInternal(reinterpret_cast<mach_vm_address_t>(prologue + moved), func+off, false, true, false);

		if (getError() == Error::NoError) {
			return reinterpret_cast<mach_vm_address_t>(tempDataPtr);
		} else {
			SYSLOG("patcher", "failed to route an inner trempoline");
		}
	}

	return 0;
}

#ifdef LILU_KEXTPATCH_SUPPORT
OSReturn KernelPatcher::onOSKextUnload(void *thisKext) {
	OSReturn status = kOSReturnError;

	auto patcher = that;
	if (patcher) {
		// Prevent handling kexts if we are unloading, which may change the head of the kmod list.
		patcher->isKextUnloading = true;
		status = FunctionCast(onOSKextUnload, patcher->orgOSKextUnload)(thisKext);
		patcher->isKextUnloading = false;
	}

	return status;
}

void KernelPatcher::onOSKextSaveLoadedKextPanicList() {
	if (!that) {
		return;
	}

	FunctionCast(onOSKextSaveLoadedKextPanicList, that->orgOSKextSaveLoadedKextPanicList)();

	if (!atomic_load_explicit(&that->activated, memory_order_relaxed)) {
		return;
	}

	// Flag set during OSKext::unload() to prevent triggering during an unload.
	if (that->isKextUnloading) {
		return;
	}
	
	DBGLOG("patcher", "invoked at kext loading");

	kmod_info_t *kmod = *that->kextKmods;
	if (kmod) {
		that->processLoadedKext(kmod);
	} else {
		SYSLOG("patcher", "no kext is currently loaded, this should not happen");
	}
}

#if defined(__i386__)

kern_return_t KernelPatcher::onKmodCreateInternal(kmod_info_t *kmod, kmod_t *id) {
	if (!that)
		return KERN_INVALID_ARGUMENT;
	
	kern_return_t result = FunctionCast(onKmodCreateInternal, that->orgKmodCreateInternal)(kmod, id);
	if (result == KERN_SUCCESS) {
		DBGLOG("patcher", "invoked at kext loading");
		that->processLoadedKext(kmod);
	}
	
	return result;
}

#endif

void KernelPatcher::processKext(kmod_info_t *kmod, bool loaded) {
	uint64_t kmodAddr = (uint64_t)kmod->address;

	for (size_t i = 0; i < khandlers.size(); i++) {
		auto handler = khandlers[i];
		if (loaded && !handler->loaded)
			continue;

		if (!strncmp(handler->id, kmod->name, KMOD_MAX_NAME)) {
			DBGLOG("patcher", "caught the right kext %s at " PRIKADDR ", invoking handler", kmod->name, CASTKADDR(kmodAddr));
			if (!kinfos[handler->index]->isCurrentBinary(kmodAddr)) {
				SYSLOG("patcher", "uuid mismatch for %s at " PRIKADDR ", ignoring", kmod->name, CASTKADDR(kmodAddr));
				continue;
			}
			handler->address = kmodAddr;
			handler->size = kmod->size;
			handler->handler(handler);

			// Remove the item
			if (!khandlers[i]->reloadable)
				khandlers.erase(i);
			break;
		}
	}
}

void KernelPatcher::processAlreadyLoadedKexts(kmod_info_t *first, kmod_info_t *last) {
	DBGLOG("patcher", "processing already loaded kexts by iterating over all kmods");

	for (kmod_info_t *kmod = first; kmod && kmod != last; kmod = kmod->next)
		processKext(kmod, true);
}

void KernelPatcher::processLoadedKext(kmod_info_t *kmod) {
	if (waitingForAlreadyLoadedKexts) {
		// The new kext is handled below, for it might not have a handler looking for already loaded kexts
		waitingForAlreadyLoadedKexts = false;
		processAlreadyLoadedKexts(kmod->next);
	}

	DBGLOG("patcher", "newly loaded kext is " PRIKADDR " and its name is %.*s (start func is " PRIKADDR ")",
		   CASTKADDR((uint64_t)kmod->address), KMOD_MAX_NAME, kmod->name, CASTKADDR((uint64_t)kmod->start));
	processKext(kmod, false);
}
#endif /* LILU_KEXTPATCH_SUPPORT */
