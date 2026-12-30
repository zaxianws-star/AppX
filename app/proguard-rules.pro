-repackageclasses 'com.apkencryptor.internal'
-allowaccessmodification
-optimizationpasses 5

-keep public class com.apkencryptor.MainActivity { *; }
-keep class com.apkencryptor.ui.** { *; }
-keep class com.apkencryptor.model.** { *; }
-keepclasseswithmembernames class * {
    native <methods>;
}

-keep class com.android.apksig.** { *; }
-dontwarn com.android.apksig.**

-keep class org.bouncycastle.** { *; }
-dontwarn org.bouncycastle.**
