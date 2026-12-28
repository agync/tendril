# The JNI layer builds this exception by name, so R8 must not rename or remove it.
-keep class dev.tendril.TendrilRefusedException { *; }

# The JNI layer also builds this one by name.
-keep class dev.tendril.TendrilMeetingException { *; }

# The JNI layer also builds this one by name.
-keep class dev.tendril.TendrilGroupV2Exception { *; }

# The JNI layer also builds this one by name.
-keep class dev.tendril.TendrilPairingException { *; }

# The JNI layer also builds this one by name.
-keep class dev.tendril.TendrilGrantException { *; }

# The JNI layer also builds these three by name.
-keep class dev.tendril.TendrilCodedException { *; }
-keep class dev.tendril.TendrilStreamException { *; }
-keep class dev.tendril.TendrilStreamStateException { *; }
