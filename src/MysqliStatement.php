<?php

namespace Ember;

/**
 * A prepared statement of {@see Mysqli}, with a CLIENT span per execution. Of what it gives only the rows of `get_result()`
 * are observed: those of `bind_result()` have no names.
 *
 * @internal
 */
final class MysqliStatement extends \mysqli_stmt
{
    /** @var Mysqli */
    private $connection;
    /** @var string */
    private $sql;
    /** @var array<string,string> */
    private $attributes;
    /** @var array references to the variables bind_param() bound */
    private $bound = [];
    /** @var Access|null what the last execution adds its rows to */
    private $access;
    /** @var int|null */
    private $at;

    public function __construct(Mysqli $connection, string $sql)
    {
        parent::__construct($connection, $sql);
        $this->connection = $connection;
        $this->sql = $sql;
        $this->attributes = Sql::attributes($sql, 'mysql');
    }

    #[\ReturnTypeWillChange]
    public function bind_param($types, &...$vars)
    {
        $bound = parent::bind_param($types, ...$vars);
        if ($bound) {
            $this->bound = $vars;
        }
        return $bound;
    }

    #[\ReturnTypeWillChange]
    public function execute($params = null)
    {
        $args = \func_get_args();
        $this->access = null;
        $ran = $this->connection->traced($this->attributes, function () use ($args) {
            return parent::execute(...$args);
        });
        $access = $ran ? Client::access() : null;
        if ($access !== null) {
            try {
                $rows = $this->field_count > 0;
                $this->at = $access->statement($this->sql, true, $params ?? $this->bound, $rows ? 0 : (int) $this->affected_rows);
                $this->access = $rows && $this->at !== null ? $access : null;
            } catch (\Throwable $e) {
            }
        }
        return $ran;
    }

    #[\ReturnTypeWillChange]
    public function get_result()
    {
        $result = parent::get_result();
        if ($this->access !== null && $result !== false) {
            try {
                $this->access->count($this->at, (int) $result->num_rows);
                Mysqli::rows($this->access, $this->at, $result);
            } catch (\Throwable $e) {
            }
            $this->access = null;
        }
        return $result;
    }

    #[\ReturnTypeWillChange]
    public function store_result()
    {
        $stored = parent::store_result();
        if ($stored && $this->access !== null) {
            $this->access->count($this->at, (int) $this->num_rows);
        }
        return $stored;
    }
}
