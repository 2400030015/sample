package com.example.training.orders.web;

import com.example.training.orders.model.OrderRow;
import com.example.training.orders.model.OrderStatus;
import com.example.training.orders.repository.OrderHistoryRepository;
import java.time.LocalDate;
import java.util.List;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/customers/{customerId}/orders")
public class OrderHistoryController {

    private final OrderHistoryRepository repository;

    public OrderHistoryController(OrderHistoryRepository repository) {
        this.repository = repository;
    }

    @GetMapping
    public ResponseEntity<List<OrderRow>> history(
            @PathVariable long customerId,
            @RequestParam(value = "status", required = false) OrderStatus status,
            @RequestParam(value = "from", required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate from,
            @RequestParam(value = "reference", required = false) String referencePrefix) {
        return ResponseEntity.ok(repository.findOrders(customerId, status, from, referencePrefix));
    }
}
