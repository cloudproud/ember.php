<?php

namespace Ember;

/**
 * A prepared statement of {@see Mysqli}, with a CLIENT span per execution.
 *
 * @internal
 */
final class MysqliStatement extends \mysqli_stmt
{
    /** @var Mysqli */
    private $connection;
    /** @var array<string,string> */
    private $attributes;

    public function __construct(Mysqli $connection, string $sql)
    {
        parent::__construct($connection, $sql);
        $this->connection = $connection;
        $this->attributes = Sql::attributes($sql, 'mysql');
    }

    #[\ReturnTypeWillChange]
    public function execute($params = null)
    {
        $args = \func_get_args();
        return $this->connection->traced($this->attributes, function () use ($args) {
            return parent::execute(...$args);
        });
    }
}
