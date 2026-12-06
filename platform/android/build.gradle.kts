buildscript {
    dependencies {
        // AGP applies built-in Kotlin; pin its compiler without applying the legacy plugin.
        classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:2.2.20")
    }
}

plugins {
    id("com.android.application") version "9.4.1" apply false
    id("com.android.library") version "9.4.1" apply false
}
