plugins {
    id("com.android.application")
}

android {
    namespace = "dev.aimini.skinflasher"
    compileSdk = 34

    defaultConfig {
        applicationId = "dev.aimini.skinflasher"
        minSdk = 26
        targetSdk = 34
        versionCode = 1
        versionName = "1.0"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}
