
package com.livingvoices.edgeservice.config;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

@RestController
public class TestWriteController {

    @PostMapping("/recording/recordings")
    public Mono<String> createRecording() {
        return Mono.just("created");
    }
}
