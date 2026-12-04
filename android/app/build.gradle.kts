plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
}

val libboxLock = groovy.json.JsonSlurper().parse(rootProject.file("third_party/libbox.lock.json")) as Map<*, *>
val kernelVersion = ((libboxLock["singbox"] as Map<*, *>)["tag"] as String).removePrefix("v")

android {
    namespace = "com.yuanc.client"
    compileSdk = 35
    buildToolsVersion = "35.0.0"
    defaultConfig {
        applicationId = "com.yuanc.client"
        minSdk = 30
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
        buildConfigField("String", "KERNEL_VERSION", "\"$kernelVersion\"")
        ndk { abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64") }
    }
    buildFeatures { compose = true; aidl = true; buildConfig = true }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    lint { abortOnError = true; checkReleaseBuilds = false }
}
kotlin { jvmToolchain(17) }
dependencies {
    implementation(project(":core"))
    implementation(files("../third_party/libbox/libbox.aar"))
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.core.ktx)
    implementation(libs.kotlinx.coroutines.android)
}
