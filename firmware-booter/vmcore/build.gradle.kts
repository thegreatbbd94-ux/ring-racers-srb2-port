plugins {
    id("org.jetbrains.kotlin.jvm")
    id("org.jetbrains.kotlin.plugin.serialization")
}

// Pure Kotlin/JVM: VM model, validation, QEMU command line, image preparation, VNC (RFB) client, library storage.
java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}
kotlin {
    compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) }
}

dependencies {
    api(project(":analyzer"))
    api("org.jetbrains.kotlinx:kotlinx-serialization-json:1.7.3")
    // Pure-Java decoders used to unpack OTA payloads (works on Android as well)
    implementation("org.tukaani:xz:1.10")
    implementation("org.itadaki:bzip2:0.9.1")
    implementation("org.brotli:dec:0.1.2")
    testImplementation(kotlin("test"))
    testImplementation(testFixtures(project(":analyzer")))
    testImplementation(platform("org.junit:junit-bom:5.11.3"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.test {
    useJUnitPlatform()
    testLogging { events("failed"); exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL }
}
