package io.tracelens.importer;

import jakarta.servlet.Filter;
import jakarta.servlet.MultipartConfigElement;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.config.annotation.AsyncSupportConfigurer;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@Configuration
@ConditionalOnProperty(name = "TL_UPLOAD_ENABLED", havingValue = "true")
class WebConfig implements WebMvcConfigurer {
    @Bean
    MultipartConfigElement uploadMultipart() {
        return new MultipartConfigElement("", Storage.MAX_UPLOAD, Storage.MAX_UPLOAD + 65536, 0);
    }

    @Bean
    FilterRegistrationBean<Filter> uploadAuth(UploadController controller) {
        Filter filter = (request, response, chain) -> {
            var httpRequest = (HttpServletRequest) request;
            if ("POST".equals(httpRequest.getMethod())) {
                try {
                    controller.uploader(httpRequest.getHeader("Authorization"));
                } catch (ResponseStatusException denied) {
                    ((HttpServletResponse) response).sendError(denied.getStatusCode().value());
                    return;
                }
            }
            chain.doFilter(request, response);
        };
        var registration = new FilterRegistrationBean<>(filter);
        registration.addUrlPatterns("/api/batches");
        return registration;
    }

    @Bean
    ThreadPoolTaskExecutor uploadStreams() {
        var executor = new ThreadPoolTaskExecutor();
        executor.setCorePoolSize(4);
        executor.setMaxPoolSize(32);
        executor.setQueueCapacity(0);
        executor.setThreadNamePrefix("windows-task-sse-");
        return executor;
    }

    @Override
    public void configureAsyncSupport(AsyncSupportConfigurer configurer) {
        configurer.setTaskExecutor(uploadStreams());
        configurer.setDefaultTimeout(70_000);
    }
}
