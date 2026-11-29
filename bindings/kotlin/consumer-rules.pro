# The JNI layer builds this exception by name, so R8 must not rename or remove it.
-keep class dev.tendril.TendrilRefusedException { *; }

# The JNI layer also builds this one by name.
-keep class dev.tendril.TendrilMeetingException { *; }
