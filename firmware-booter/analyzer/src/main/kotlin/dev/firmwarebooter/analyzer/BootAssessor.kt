package dev.firmwarebooter.analyzer

/**
 * Decides — honestly — whether a firmware has any realistic chance of booting on a *generic* QEMU machine.
 * Rule of thumb: images built for PC-like/virtual hardware can boot; images built for one phone's SoC cannot.
 */
object BootAssessor {
    data class Input(
        val kind: FirmwareKind,
        val container: ContainerType,
        val fileName: String,
        val android: AndroidVersionInfo?,
        val abi: AbiInfo,
        val device: DeviceInfo,
        val partitions: List<PartitionInfo>,
        val hasKernel: Boolean,
        val hasRamdisk: Boolean,
        val payload: PayloadInfo?,
        val hasMismatch: Boolean,
        val incrementalOta: Boolean,
        val blockOtaNeedsConversion: Boolean,
        val hostCpu: HostCpu,
        val isoInfo: Iso9660.Info?,
        val rawFormat: ImageFormat?,
        val hasSystemSource: Boolean,
        val unreadableErofs: Boolean,
        val unsupportedContainer: Boolean,
    )

    fun assess(i: Input): Pair<BootAssessment, List<Finding>> {
        val reasons = ArrayList<String>()
        val findings = ArrayList<Finding>()
        var level = BootLevel.LIKELY
        fun worsen(l: BootLevel, reason: String) { if (l.ordinal > level.ordinal) level = l; reasons.add(reason) }

        val api = i.android?.apiLevel
        var guest: GuestArch? = i.abi.primaryGuest
        var strategy = BootStrategy.NONE

        if (i.unsupportedContainer) {
            return BootAssessment(BootLevel.IMPOSSIBLE, BootStrategy.NONE, null, "This file can't be read.", listOf("Unsupported or unrecognised container.")) to findings
        }
        if (i.hasMismatch) worsen(BootLevel.IMPOSSIBLE, "Integrity check failed — the file is corrupt or incomplete.")

        val hasBootPart = i.hasKernel || i.partitions.any { it.role == PartitionRole.BOOT || it.role == PartitionRole.KERNEL || it.role == PartitionRole.INIT_BOOT }

        when (i.kind) {
            FirmwareKind.ANDROID_X86_ISO, FirmwareKind.ISO_OTHER -> {
                strategy = BootStrategy.ISO_CDROM
                if (guest == null || guest.family != CpuFamily.X86) guest = if (api != null && api < 21) GuestArch.X86 else GuestArch.X86_64
                if (i.kind == FirmwareKind.ANDROID_X86_ISO) {
                    if (api != null && api < 14) worsen(BootLevel.POSSIBLE, "Very old Android-x86 port; drivers may not match QEMU's virtual hardware.")
                    else reasons.add("Android-x86 style images are built for generic PC hardware, which QEMU emulates well.")
                } else worsen(BootLevel.UNLIKELY, "This ISO doesn't look like Android; it may be another operating system.")
            }
            FirmwareKind.RAW_DISK_IMAGE -> {
                strategy = BootStrategy.DISK_IMAGE
                worsen(BootLevel.POSSIBLE, "Disk image contents weren't inspected; it boots only if it was built for PC-style hardware.")
                if (guest == null) guest = GuestArch.X86_64
            }
            FirmwareKind.BOOT_IMAGE_ONLY -> {
                worsen(BootLevel.IMPOSSIBLE, "A boot image contains only a kernel and ramdisk — there is no system to run.")
            }
            else -> {
                if (i.incrementalOta) worsen(BootLevel.IMPOSSIBLE, "Incremental OTA: it only patches an existing system and can't be installed on its own.")
                else if (!i.hasSystemSource) worsen(BootLevel.IMPOSSIBLE, "No system or super partition inside, nothing to run.")
                else if (!hasBootPart) {
                    worsen(BootLevel.UNLIKELY, "There is no boot image/kernel in this package. Without a compatible kernel the system can't start.")
                } else strategy = BootStrategy.KERNEL_DIRECT

                if (strategy == BootStrategy.KERNEL_DIRECT) {
                    val soc = i.device.socFamily
                    when {
                        soc == SocFamily.EMULATOR -> {
                            worsen(BootLevel.UNLIKELY, "Official emulator/Cuttlefish images expect Google's goldfish/ranchu devices (graphics pipe, sensors). Upstream QEMU doesn't provide them, so boot usually stalls or loops.")
                            findings.add(Finding(FindingCode.EMULATOR_GRAPHICS, Severity.WARNING, "Needs Google emulator virtual devices",
                                "Kernel and early init may start, but SurfaceFlinger typically fails without the goldfish graphics pipe."))
                        }
                        soc != null && !soc.genericFriendly -> {
                            worsen(BootLevel.UNLIKELY, "Built for a ${soc.label} phone. Its kernel, device tree and vendor drivers expect that exact SoC, which generic QEMU doesn't emulate.")
                            findings.add(Finding(FindingCode.PHONE_SPECIFIC_HARDWARE, Severity.WARNING, "Device-specific phone firmware (${soc.label})",
                                "Expect a kernel panic, a hang before the boot animation, or a bootloop. This is a limitation of generic QEMU, not of the file."))
                            findings.add(Finding(FindingCode.VENDOR_KERNEL, Severity.INFO, "The kernel inside is a vendor kernel",
                                "It can only be analysed (version, ABI, partitions); running it needs real SoC hardware."))
                        }
                        soc == SocFamily.INTEL -> reasons.add("Targets x86 PC-like hardware, which QEMU can emulate.")
                        soc == SocFamily.GENERIC -> worsen(BootLevel.POSSIBLE, "Generic (GSI-style) system, boots only with a matching generic kernel.")
                        else -> worsen(BootLevel.UNLIKELY, "Hardware platform unknown; most Android builds target specific devices.")
                    }
                    if (api != null && api <= 15 && soc != SocFamily.INTEL) {
                        worsen(BootLevel.UNLIKELY, "Android ${i.android?.release ?: api} predates today's virtual hardware: its kernels target goldfish/OMAP boards that upstream QEMU doesn't have.")
                        findings.add(Finding(FindingCode.VERSION_ANCIENT, Severity.WARNING, "Very old Android (API $api)",
                            "Only Android-x86 ports of this era are known to boot in modern QEMU."))
                    }
                    if (i.payload != null && !i.payload.isIncremental)
                        reasons.add("Images will be unpacked from payload.bin before the first boot.")
                    if (i.blockOtaNeedsConversion) reasons.add("system.new.dat will be converted to a raw image before the first boot.")
                }
            }
        }

        if (guest != null && i.hostCpu != HostCpu.UNKNOWN && i.hostCpu.family != guest.family) {
            findings.add(Finding(FindingCode.ARCH_HOST_MISMATCH, Severity.WARNING, "Cross-architecture emulation: ${guest.displayName} guest on a ${i.hostCpu} device",
                "Everything runs through software translation (TCG). Expect very slow booting — minutes, not seconds."))
        }
        findings.add(Finding(FindingCode.BOOT_STRATEGY, Severity.INFO, "Boot method: ${strategy.label}"))

        val summary = when (level) {
            BootLevel.LIKELY -> "Should boot on generic QEMU (software emulation, so it will be slow)."
            BootLevel.POSSIBLE -> "May boot; success depends on drivers and graphics support."
            BootLevel.UNLIKELY -> "Unlikely to boot on generic QEMU. You can still add it to the library, boot it and watch the log."
            BootLevel.IMPOSSIBLE -> "Can't boot as imported."
        }
        return BootAssessment(level, if (level == BootLevel.IMPOSSIBLE) strategy.takeIf { it != BootStrategy.NONE } ?: BootStrategy.NONE else strategy, guest, summary, reasons) to findings
    }
}
