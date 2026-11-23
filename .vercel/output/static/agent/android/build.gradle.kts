plugins {
    id("com.android.application") version "8.4.2"
    kotlin("android") version "1.9.24"
}

val isolatedBuild = file(
    System.getenv("LEXIS_ANDROID_BUILD_DIR")
        ?: "/workspace/lexis-test/production-readiness/cache/android-build-pr004"
)
layout.buildDirectory.set(isolatedBuild)

android {
    namespace = "lexis"
    compileSdk = 34
    defaultConfig {
        applicationId = "app.lexis.vpn.test"
        minSdk = 29
        targetSdk = 34
        versionCode = 1
        versionName = "0.0.1-unsigned-test"
    }
    sourceSets {
        getByName("main") {
            manifest.srcFile("AndroidManifest.xml")
            // Keep LexisVpnService.kt at its baseline path. Build output lives
            // outside this source directory so it is not compiled as input.
            kotlin.srcDirs(".")
            res.srcDirs("res")
            assets.srcDirs("assets")
        }
    }
    packaging { resources.excludes += "META-INF/*.kotlin_module" }
    buildTypes {
        getByName("debug") {
            isMinifyEnabled = false
        }
        create("unsigned") {
            initWith(getByName("debug"))
            isMinifyEnabled = false
            signingConfig = null
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    lint { abortOnError = false }
}

tasks.withType<org.jetbrains.kotlin.gradle.tasks.KotlinCompile>().configureEach {
    exclude("**/*.kts")
    exclude("**/*.mjs")
    exclude("**/*.py")
}


afterEvaluate {
    tasks.matching { it.name.startsWith("sign") || it.name.contains("Sign") }.configureEach {
        enabled = false
        description = "Signing is disabled for the unsigned test path; do not use debug.keystore"
    }
}

tasks.register("packageUnsignedTestApk") {
    group = "build"
    description = "Package an unsigned test APK from compiled classes; never reads or creates a keystore"
    dependsOn("compileUnsignedKotlin", "processUnsignedResources")
    doLast {
        val script = file("package-unsigned.py")
        val androidHome = System.getenv("ANDROID_HOME") ?: System.getenv("ANDROID_SDK_ROOT")
            ?: throw GradleException("BUILD_BLOCKED: ANDROID_HOME is not set")
        exec {
            commandLine(
                "python3",
                script.absolutePath,
                androidHome,
                project.projectDir.absolutePath,
                layout.buildDirectory.get().asFile.absolutePath
            )
        }
    }
}
