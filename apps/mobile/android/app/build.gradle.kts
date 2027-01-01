plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.k0ngk0ng.wirepass"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.k0ngk0ng.wirepass"
        minSdk = 29
        targetSdk = 35
        versionCode = 31
        versionName = "0.2.30"

        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }
    }

    buildFeatures {
        buildConfig = true
    }

    flavorDimensions += "network"

    productFlavors {
        create("offline") {
            dimension = "network"
            buildConfigField("boolean", "SYNC_ENABLED", "false")
            externalNativeBuild {
                cmake {
                    arguments += "-DWP_FLAVOR=offline"
                }
            }
        }
        create("sync") {
            dimension = "network"
            applicationIdSuffix = ".sync"
            buildConfigField("boolean", "SYNC_ENABLED", "true")
            externalNativeBuild {
                cmake {
                    arguments += "-DWP_FLAVOR=sync"
                }
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = signingConfigs.getByName("debug")
        }
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.activity:activity-ktx:1.10.0")
    implementation("androidx.biometric:biometric:1.1.0")
    "syncImplementation"("com.journeyapps:zxing-android-embedded:4.3.0")
}
